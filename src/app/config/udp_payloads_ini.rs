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

//! INI parser/serializer for reusable custom UDP payload profiles in `[UdpPayloads]`.

use super::ini_read::unescape_multiline;
use super::ini_write::escape_multiline;
use crate::model::{
    MAX_UDP_PAYLOAD_BYTES, UdpPayloadEncoding, UdpPayloadProfile, decode_udp_payload,
    is_valid_udp_profile_name,
};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

#[derive(Default)]
pub(super) struct UdpPayloadDraft {
    name: Option<String>,
    port: Option<u16>,
    encoding: Option<UdpPayloadEncoding>,
    raw_data: Option<String>,
    raw_pad: Option<String>,
    description: Option<String>,
}

pub(super) fn parse_udp_payload_entry(
    key: &str,
    val: &str,
    drafts: &mut BTreeMap<usize, UdpPayloadDraft>,
) {
    let Some(rest) = key
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("profile"))
        .and_then(|_| key.get(7..))
    else {
        return;
    };
    let digit_end = rest
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    if digit_end == 0 {
        return;
    }
    let Ok(idx) = rest[..digit_end].parse::<usize>() else {
        return;
    };
    if idx >= 1024 {
        return;
    }
    let suffix = &rest[digit_end..];
    let entry = drafts.entry(idx).or_default();
    if suffix.eq_ignore_ascii_case("name") {
        entry.name = Some(val.trim().to_string());
    } else if suffix.eq_ignore_ascii_case("port") {
        entry.port = val.trim().parse::<u16>().ok().filter(|&p| p > 0);
    } else if suffix.eq_ignore_ascii_case("encoding") {
        entry.encoding = Some(UdpPayloadEncoding::from_str_lossy(val));
    } else if suffix.eq_ignore_ascii_case("data") {
        entry.raw_data = Some(unescape_multiline(val));
    } else if suffix.eq_ignore_ascii_case("padto") {
        entry.raw_pad = Some(val.trim().to_string());
    } else if suffix.eq_ignore_ascii_case("desc") {
        entry.description = Some(unescape_multiline(val));
    }
}

pub(super) fn finalize_udp_payload_drafts(
    drafts: BTreeMap<usize, UdpPayloadDraft>,
) -> (Vec<UdpPayloadProfile>, Vec<String>) {
    let mut profiles = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_names = HashSet::new();

    for (idx, draft) in drafts {
        let Some(raw_name) = draft.name else {
            continue;
        };
        let normalized_name = raw_name.trim().to_ascii_lowercase();
        if !is_valid_udp_profile_name(&normalized_name) {
            let msg = format!(
                "Ignored invalid UDP payload profile name '{raw_name}' at Profile{idx}Name"
            );
            tracing::warn!("{msg}");
            warnings.push(msg);
            continue;
        }
        if !seen_names.insert(normalized_name.clone()) {
            let msg = format!("Ignored duplicate UDP payload profile '{normalized_name}'");
            tracing::warn!("{msg}");
            warnings.push(msg);
            continue;
        }
        let min_pad_bytes = match draft.raw_pad.as_deref() {
            None | Some("") => None,
            Some(raw_pad) => match raw_pad.parse::<u16>() {
                Ok(0) => None,
                Ok(n) if usize::from(n) <= MAX_UDP_PAYLOAD_BYTES => Some(n),
                _ => {
                    let msg = format!(
                        "Ignored UDP payload profile '{normalized_name}' due to invalid PadTo '{raw_pad}'"
                    );
                    tracing::warn!("{msg}");
                    warnings.push(msg);
                    continue;
                }
            },
        };
        let encoding = draft.encoding.unwrap_or(UdpPayloadEncoding::Text);
        let raw_data = draft.raw_data.unwrap_or_default();
        if let Err(err) = decode_udp_payload(encoding, &raw_data, min_pad_bytes) {
            let msg = format!("Ignored invalid UDP payload profile '{normalized_name}': {err}");
            tracing::warn!("{msg}");
            warnings.push(msg);
            continue;
        }
        profiles.push(UdpPayloadProfile {
            name: normalized_name,
            port: draft.port,
            encoding,
            raw_data,
            min_pad_bytes,
            description: draft.description.unwrap_or_default(),
        });
    }

    (profiles, warnings)
}

pub(super) fn write_udp_payloads_section(profiles: &[UdpPayloadProfile], s: &mut String) {
    if profiles.is_empty() {
        return;
    }
    let _ = writeln!(s, "\n[UdpPayloads]");
    for (idx, profile) in profiles.iter().enumerate() {
        let _ = writeln!(s, "Profile{idx}Name={}", profile.name);
        let _ = writeln!(s, "Profile{idx}Port={}", profile.port.unwrap_or(0));
        let _ = writeln!(s, "Profile{idx}Encoding={}", profile.encoding.as_str());
        let _ = writeln!(
            s,
            "Profile{idx}Data={}",
            escape_multiline(&profile.raw_data)
        );
        let _ = writeln!(
            s,
            "Profile{idx}PadTo={}",
            profile.min_pad_bytes.unwrap_or(0)
        );
        let _ = writeln!(
            s,
            "Profile{idx}Desc={}",
            escape_multiline(&profile.description)
        );
    }
}
