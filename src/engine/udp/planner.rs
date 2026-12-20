// SPDX-FileCopyrightText: 2027 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Precompiled UDP payload resolution (5-layer precedence) and dynamic per-probe generators.

use super::catalog::BUILTIN_PRESETS;
use crate::config::AppConfig;
use crate::model::{
    MAX_UDP_PAYLOAD_BYTES, TargetSpec, UdpPayloadEncoding, UdpPayloadProfile, UdpTargetPayloadRef,
    decode_udp_payload,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_probe_entropy() -> u64 {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut z = seq.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Dynamic protocol probe kinds whose transaction identifiers or padding are generated per probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicPresetKind {
    /// QUIC v1/DoQ GREASE Initial packet (`0x0a0a0a0a`) padded to 1200 bytes (RFC 9000 §§6, 14.1).
    QuicInitial,
    /// DNS root NS IN standard query with fresh 16-bit transaction ID (RFC 1035).
    DnsRootNs,
    /// STUN Binding Request with Magic Cookie `0x2112A442` and fresh 12-byte transaction ID.
    StunBinding,
    /// mDNS `_services._dns-sd._udp.local` PTR query with QU unicast-response bit `0x8001` (RFC 6762).
    MdnsServicesPtr,
    /// CoAP CON `GET /.well-known/core` request with fresh 16-bit Message ID (RFC 7252).
    CoapWellKnownCore,
    /// SIP `OPTIONS sip:nm SIP/2.0` probe with mandatory headers and fresh branch/Call-ID (RFC 3261).
    SipOptions,
    /// `SNMPv3` Discovery `GetRequest` with `Reportable` flag (`0x04`) and fresh IDs (RFC 3414 §4).
    Snmpv3Discovery,
}

/// Compiled UDP probe plan reusable across probe sweeps with `O(1)` cloning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpProbePlan {
    /// Immutable payload buffer compiled once from profile, inline spec, static built-in, or fallback.
    Static(Arc<[u8]>),
    /// Per-probe generator for dynamic IDs, nonces, or 1200-byte QUIC anti-amplification padding.
    Dynamic(DynamicPresetKind),
}

impl UdpProbePlan {
    /// Returns the payload bytes to transmit on the wire for one probe cycle.
    #[must_use]
    pub fn materialize_bytes(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Static(bytes) => Cow::Borrowed(bytes),
            Self::Dynamic(kind) => Cow::Owned(build_dynamic_payload(*kind)),
        }
    }
}

/// Precompiled UDP payload table built once on engine startup and `ApplyConfig`.
#[derive(Debug, Clone, Default)]
pub struct CompiledUdpConfig {
    by_name: HashMap<String, Arc<[u8]>>,
    by_port: HashMap<u16, Arc<[u8]>>,
    global_fallback: Option<Arc<[u8]>>,
    generic_buffer_len: usize,
}

impl CompiledUdpConfig {
    /// Compiles all `[UdpPayloads]` profiles and `UdpCustomPayload` fallback into shared buffers.
    #[must_use]
    pub fn from_app_config(cfg: &AppConfig) -> (Self, Vec<String>) {
        let mut by_name = HashMap::new();
        let mut by_port = HashMap::new();
        let mut warnings = Vec::new();

        for profile in &cfg.udp_payloads {
            compile_profile_into_maps(profile, &mut by_name, &mut by_port, &mut warnings);
        }

        let global_fallback = compile_global_fallback(&cfg.ping.udp_custom_payload, &mut warnings);
        let compiled = Self {
            by_name,
            by_port,
            global_fallback,
            generic_buffer_len: cfg.ping.buffer_size.clamp(1, MAX_UDP_PAYLOAD_BYTES),
        };
        (compiled, warnings)
    }

    /// Resolves the [`UdpProbePlan`] for `spec` on destination UDP `port` using 5-layer precedence:
    /// inline override -> port-bound custom profile -> Layer A built-in preset
    /// -> global `UdpCustomPayload` -> `buffer_size` generic `b'u'` fill.
    ///
    /// # Errors
    /// Returns a human-readable configuration error when an explicit `@profile` does not exist or inline
    /// `#hex:` / `#text:` syntax is invalid.
    pub fn resolve_target_plan(
        &self,
        spec: &TargetSpec,
        port: u16,
    ) -> Result<UdpProbePlan, String> {
        if let Some(inline) = &spec.udp_payload_spec {
            return match inline {
                UdpTargetPayloadRef::InlineHex(raw) => {
                    decode_udp_payload(UdpPayloadEncoding::Hex, raw, None)
                        .map(|b| UdpProbePlan::Static(Arc::from(b)))
                }
                UdpTargetPayloadRef::InlineText(raw) => {
                    decode_udp_payload(UdpPayloadEncoding::Text, raw, None)
                        .map(|b| UdpProbePlan::Static(Arc::from(b)))
                }
                UdpTargetPayloadRef::NamedProfile(name) => {
                    let key = name.trim().to_ascii_lowercase();
                    self.by_name
                        .get(&key)
                        .cloned()
                        .map(UdpProbePlan::Static)
                        .ok_or_else(|| format!("UDP payload profile '@{name}' not found"))
                }
            };
        }

        if let Some(buf) = self.by_port.get(&port) {
            return Ok(UdpProbePlan::Static(Arc::clone(buf)));
        }
        if let Some(built_in) = resolve_builtin_preset(port) {
            return Ok(built_in);
        }
        if let Some(global) = &self.global_fallback {
            return Ok(UdpProbePlan::Static(Arc::clone(global)));
        }

        Ok(UdpProbePlan::Static(Arc::from(vec![
            b'u';
            self.generic_buffer_len
        ])))
    }
}

fn compile_profile_into_maps(
    profile: &UdpPayloadProfile,
    by_name: &mut HashMap<String, Arc<[u8]>>,
    by_port: &mut HashMap<u16, Arc<[u8]>>,
    warnings: &mut Vec<String>,
) {
    match decode_udp_payload(profile.encoding, &profile.raw_data, profile.min_pad_bytes) {
        Ok(bytes) => {
            let shared: Arc<[u8]> = Arc::from(bytes);
            by_name.insert(profile.name.to_ascii_lowercase(), Arc::clone(&shared));
            if let Some(port) = profile.port.filter(|&p| p > 0) {
                by_port.entry(port).or_insert(shared);
            }
        }
        Err(err) => {
            let msg = format!("Invalid UDP payload profile '{}': {err}", profile.name);
            tracing::warn!("{msg}");
            warnings.push(msg);
        }
    }
}

fn compile_global_fallback(raw: &str, warnings: &mut Vec<String>) -> Option<Arc<[u8]>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = if let Some(hex) = trimmed
        .strip_prefix("hex:")
        .or_else(|| trimmed.strip_prefix("HEX:"))
    {
        decode_udp_payload(UdpPayloadEncoding::Hex, hex, None)
    } else if let Some(txt) = trimmed
        .strip_prefix("text:")
        .or_else(|| trimmed.strip_prefix("TEXT:"))
    {
        decode_udp_payload(UdpPayloadEncoding::Text, txt, None)
    } else {
        decode_udp_payload(UdpPayloadEncoding::Text, trimmed, None)
    };
    match decoded {
        Ok(bytes) => Some(Arc::from(bytes)),
        Err(err) => {
            let msg = format!("Invalid global UdpCustomPayload ignored: {err}");
            tracing::warn!("{msg}");
            warnings.push(msg);
            None
        }
    }
}

pub(super) fn resolve_builtin_preset(port: u16) -> Option<UdpProbePlan> {
    match port {
        443 | 853 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::QuicInitial)),
        53 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::DnsRootNs)),
        3478 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::StunBinding)),
        5353 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::MdnsServicesPtr)),
        5683 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::CoapWellKnownCore)),
        5060 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::SipOptions)),
        161 => Some(UdpProbePlan::Dynamic(DynamicPresetKind::Snmpv3Discovery)),
        _ => BUILTIN_PRESETS
            .iter()
            .find(|preset| preset.port == port)
            .and_then(|preset| {
                decode_udp_payload(preset.encoding, preset.raw_data, preset.min_pad_bytes).ok()
            })
            .map(|bytes| UdpProbePlan::Static(Arc::from(bytes))),
    }
}

fn build_dynamic_payload(kind: DynamicPresetKind) -> Vec<u8> {
    let e = next_probe_entropy();
    match kind {
        DynamicPresetKind::QuicInitial => {
            // RFC 9000 Long Header Initial with GREASE version 0x0a0a0a0a (>= 1200B).
            let mut pkt = Vec::with_capacity(1200);
            pkt.push(0xc0);
            pkt.extend_from_slice(&0x0a0a_0a0a_u32.to_be_bytes());
            pkt.push(8);
            pkt.extend_from_slice(&e.to_be_bytes());
            pkt.push(8);
            pkt.extend_from_slice(&(e ^ 0x55aa_55aa_55aa_55aa).to_be_bytes());
            pkt.resize(1200, 0);
            pkt
        }
        DynamicPresetKind::DnsRootNs => {
            let tx_id = (e as u16).to_be_bytes();
            vec![
                tx_id[0], tx_id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x02, 0x00, 0x01,
            ]
        }
        DynamicPresetKind::StunBinding => {
            let mut pkt = Vec::with_capacity(20);
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]);
            pkt.extend_from_slice(&e.to_be_bytes());
            pkt.extend_from_slice(&(e as u32 ^ 0x3a5f_9c11).to_be_bytes());
            pkt
        }
        DynamicPresetKind::MdnsServicesPtr => {
            let tx_id = (e as u16).to_be_bytes();
            let mut pkt = vec![
                tx_id[0], tx_id[1], 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            pkt.extend_from_slice(&[
                0x09, b'_', b's', b'e', b'r', b'v', b'i', b'c', b'e', b's', 0x07, b'_', b'd', b'n',
                b's', b'-', b's', b'd', 0x04, b'_', b'u', b'd', b'p', 0x05, b'l', b'o', b'c', b'a',
                b'l', 0x00, 0x00, 0x0c, 0x80, 0x01,
            ]);
            pkt
        }
        DynamicPresetKind::CoapWellKnownCore => {
            let msg_id = (e as u16).to_be_bytes();
            vec![
                0x40, 0x01, msg_id[0], msg_id[1], 0xbb, b'.', b'w', b'e', b'l', b'l', b'-', b'k',
                b'n', b'o', b'w', b'n', 0x04, b'c', b'o', b'r', b'e',
            ]
        }
        DynamicPresetKind::SipOptions => {
            let id = e & 0xffff_ffff;
            format!(
                "OPTIONS sip:nm SIP/2.0\r\n\
Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{id:08x};rport\r\n\
Max-Forwards: 70\r\n\
To: <sip:nm@nm>\r\n\
From: <sip:nm@nm>;tag={id:08x}\r\n\
Call-ID: {id:08x}@rtt\r\n\
CSeq: 1 OPTIONS\r\n\
Content-Length: 0\r\n\r\n"
            )
            .into_bytes()
        }
        DynamicPresetKind::Snmpv3Discovery => {
            // Keep top bits clear (& 0x7f) so 2-byte BER integers stay positive.
            let m0 = ((e >> 8) as u8) & 0x7f;
            let m1 = e as u8;
            let r0 = ((e >> 24) as u8) & 0x7f;
            let r1 = (e >> 16) as u8;
            vec![
                0x30, 0x3a, 0x02, 0x01, 0x03, 0x30, 0x0f, 0x02, 0x02, m0, m1, 0x02, 0x03, 0x00,
                0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03, 0x04, 0x10, 0x30, 0x0e, 0x04, 0x00,
                0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x30, 0x12,
                0x04, 0x00, 0x04, 0x00, 0xa0, 0x0c, 0x02, 0x02, r0, r1, 0x02, 0x01, 0x00, 0x02,
                0x01, 0x00, 0x30, 0x00,
            ]
        }
    }
}
