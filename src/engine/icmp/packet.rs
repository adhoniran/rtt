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

//! Wire-format helpers for building ICMPv4/ICMPv6 Echo Requests and parsing Echo Replies.

const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

/// Builds an `ICMPv4` or `ICMPv6` Echo Request packet, embedding an optional 8-byte matching token.
#[must_use]
pub fn build_icmp_echo_packet(
    is_v6: bool,
    id: u16,
    seq: u16,
    payload_size: usize,
    token: Option<u64>,
) -> Vec<u8> {
    let size = payload_size.min(65500);
    let mut pkt = vec![0u8; 8 + size];
    pkt[0] = if is_v6 {
        ICMPV6_ECHO_REQUEST
    } else {
        ICMPV4_ECHO_REQUEST
    };
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());

    for (idx, byte) in pkt[8..].iter_mut().enumerate() {
        *byte = ((idx % 26) as u8) + b'a';
    }
    if let Some(tok) = token
        && pkt.len() >= 16
    {
        pkt[8..16].copy_from_slice(&tok.to_be_bytes());
    }

    if !is_v6 {
        let csum = internet_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    }
    pkt
}

/// Parses an `ICMPv4`/`ICMPv6` Echo Reply, returning `(sequence, optional_token, optional_ipv4_ttl)`.
#[must_use]
pub fn parse_echo_reply(
    is_v6: bool,
    is_raw: bool,
    buf: &[u8],
) -> Option<(u16, Option<u64>, Option<u8>)> {
    if is_v6 {
        return parse_icmpv6_reply(buf);
    }
    parse_icmpv4_reply(is_raw, buf)
}

fn parse_icmpv6_reply(buf: &[u8]) -> Option<(u16, Option<u64>, Option<u8>)> {
    if buf.len() < 8 || buf[0] != ICMPV6_ECHO_REPLY || buf[1] != 0 {
        return None;
    }
    let seq = u16::from_be_bytes([buf[6], buf[7]]);
    let token = extract_token(&buf[8..]);
    Some((seq, token, None))
}

fn parse_icmpv4_reply(is_raw: bool, buf: &[u8]) -> Option<(u16, Option<u64>, Option<u8>)> {
    // RAW sockets and macOS `DGRAM` ICMP sockets prepend the outer IPv4 header.
    let has_ip_hdr = is_raw || (buf.len() >= 28 && (buf[0] >> 4) == 4 && buf[9] == 1);
    let (icmp_slice, ttl) = if has_ip_hdr {
        if buf.len() < 20 {
            return None;
        }
        let ip_header_len = ((buf[0] & 0x0f) as usize) * 4;
        if ip_header_len < 20 || buf.len() < ip_header_len + 8 {
            return None;
        }
        (&buf[ip_header_len..], Some(buf[8]))
    } else {
        (buf, None)
    };

    if icmp_slice.len() < 8 || icmp_slice[0] != ICMPV4_ECHO_REPLY || icmp_slice[1] != 0 {
        return None;
    }
    let seq = u16::from_be_bytes([icmp_slice[6], icmp_slice[7]]);
    let token = extract_token(&icmp_slice[8..]);
    Some((seq, token, ttl))
}

fn extract_token(payload: &[u8]) -> Option<u64> {
    payload
        .get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
}

/// Computes the standard RFC 1071 ones'-complement Internet checksum.
pub(super) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
