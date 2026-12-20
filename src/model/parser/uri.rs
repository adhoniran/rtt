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

//! URI scheme prefix/suffix extraction (`icmp://`, `tcp://`, `udp://`) and inline UDP payload qualifiers.

use crate::model::UdpTargetPayloadRef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetScheme {
    Default,
    Icmp,
    Tcp,
    Udp,
}

fn find_ascii_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn decode_url_escaped_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push_str("\\x");
            out.push(bytes[i + 1] as char);
            out.push(bytes[i + 2] as char);
            i += 3;
            continue;
        }
        let rest = &raw[i..];
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(super) fn split_protocol_endpoint(
    token: &str,
) -> (&str, TargetScheme, Option<UdpTargetPayloadRef>) {
    let trimmed = token.trim();
    let (prefix_scheme, after_scheme) = if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("udp://"))
    {
        (TargetScheme::Udp, &trimmed[6..])
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("tcp://"))
    {
        (TargetScheme::Tcp, &trimmed[6..])
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("icmp://"))
    {
        (TargetScheme::Icmp, &trimmed[7..])
    } else {
        (TargetScheme::Default, trimmed)
    };

    let (endpoint_part, payload_ref) =
        if matches!(prefix_scheme, TargetScheme::Udp | TargetScheme::Default) {
            if let Some(hex_idx) = find_ascii_ignore_case(after_scheme, "#hex:") {
                let raw_hex = &after_scheme[hex_idx + 5..];
                (
                    &after_scheme[..hex_idx],
                    Some(UdpTargetPayloadRef::InlineHex(raw_hex.to_string())),
                )
            } else if let Some(text_idx) = find_ascii_ignore_case(after_scheme, "#text:") {
                let raw_text = &after_scheme[text_idx + 6..];
                (
                    &after_scheme[..text_idx],
                    Some(UdpTargetPayloadRef::InlineText(decode_url_escaped_text(
                        raw_text,
                    ))),
                )
            } else if let Some(at_idx) = after_scheme.rfind('@')
                && at_idx > 0
                && at_idx + 1 < after_scheme.len()
            {
                (
                    &after_scheme[..at_idx],
                    Some(UdpTargetPayloadRef::NamedProfile(
                        after_scheme[at_idx + 1..].to_string(),
                    )),
                )
            } else {
                (after_scheme, None)
            }
        } else {
            (after_scheme, None)
        };

    let (suffix_scheme, endpoint) = if endpoint_part.len() >= 4
        && endpoint_part.as_bytes()[endpoint_part.len() - 4..].eq_ignore_ascii_case(b"/udp")
    {
        (TargetScheme::Udp, &endpoint_part[..endpoint_part.len() - 4])
    } else if endpoint_part.len() >= 4
        && endpoint_part.as_bytes()[endpoint_part.len() - 4..].eq_ignore_ascii_case(b"/tcp")
    {
        (TargetScheme::Tcp, &endpoint_part[..endpoint_part.len() - 4])
    } else if endpoint_part.len() >= 5
        && endpoint_part.as_bytes()[endpoint_part.len() - 5..].eq_ignore_ascii_case(b"/icmp")
    {
        (
            TargetScheme::Icmp,
            &endpoint_part[..endpoint_part.len() - 5],
        )
    } else {
        (TargetScheme::Default, endpoint_part)
    };

    let effective_scheme = if prefix_scheme != TargetScheme::Default {
        prefix_scheme
    } else {
        suffix_scheme
    };

    match effective_scheme {
        TargetScheme::Udp => (endpoint, TargetScheme::Udp, payload_ref),
        TargetScheme::Tcp | TargetScheme::Icmp => (endpoint, effective_scheme, None),
        TargetScheme::Default => (trimmed, TargetScheme::Default, None),
    }
}
