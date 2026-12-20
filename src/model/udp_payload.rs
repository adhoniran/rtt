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

//! Custom UDP payload profile types, strict decoder (`Text`/`Hex`), and padding helpers.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Maximum IPv4 UDP datagram payload size in bytes (`65535 - 20 IP - 8 UDP`).
pub const MAX_UDP_PAYLOAD_BYTES: usize = 65_507;

/// Typical single-packet Ethernet IPv4 UDP payload threshold above which IP fragmentation occurs.
pub const UDP_IPV4_MTU_WARNING_BYTES: usize = 1_472;

/// Optional inline payload or named profile attached to a UDP target line.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpTargetPayloadRef {
    /// References a saved custom profile in `[UdpPayloads]` by name (`@profile`).
    NamedProfile(String),
    /// Inline hexadecimal payload bytes (`#hex:...`).
    InlineHex(String),
    /// Inline escaped UTF-8 text payload (`#text:...`).
    InlineText(String),
}

/// Input and storage encoding selected for a custom UDP payload profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UdpPayloadEncoding {
    /// UTF-8 text supporting `\r`, `\n`, `\t`, `\0`, `\\`, and `\xNN` byte escapes.
    Text,
    /// Hexadecimal byte string ignoring whitespace, `:`, `,`, and `0x` token prefixes.
    Hex,
}

impl UdpPayloadEncoding {
    /// Stable INI/config token representation (`text` or `hex`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            UdpPayloadEncoding::Text => "text",
            UdpPayloadEncoding::Hex => "hex",
        }
    }

    /// Parses an encoding identifier from INI text, defaulting unknown tokens to [`Self::Text`].
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("hex") {
            Self::Hex
        } else {
            Self::Text
        }
    }
}

/// Reusable UDP payload profile managed via `Manage UDP Payloads` and stored in `[UdpPayloads]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPayloadProfile {
    /// Short identifier matching `[a-z0-9_-]+`, referenced after `@` in the host list.
    pub name: String,
    /// Optional UDP port automatically matched for `udp://host:port` when no `@profile` is given.
    pub port: Option<u16>,
    /// Input encoding format (`Text` or `Hex`).
    pub encoding: UdpPayloadEncoding,
    /// Textual representation saved in `rtt.cfg`.
    pub raw_data: String,
    /// Optional minimum byte length zero-padded (`0x00`) on send (e.g., `Some(1200)` for QUIC).
    pub min_pad_bytes: Option<u16>,
    /// Human-readable description displayed in the payload library.
    pub description: String,
}

/// Validates a custom UDP profile identifier (`1..=64` ASCII `[a-z0-9_-]` characters).
#[must_use]
pub fn is_valid_udp_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Strictly decodes `raw_data` using `encoding`, validates size bounds, and applies optional zero padding.
///
/// # Errors
/// Returns a descriptive validation error on malformed hex, odd nibble counts, invalid escape sequences,
/// or sizes exceeding [`MAX_UDP_PAYLOAD_BYTES`].
pub fn decode_udp_payload(
    encoding: UdpPayloadEncoding,
    raw_data: &str,
    min_pad_bytes: Option<u16>,
) -> Result<Vec<u8>, String> {
    let mut bytes = match encoding {
        UdpPayloadEncoding::Hex => decode_hex_bytes(raw_data)?,
        UdpPayloadEncoding::Text => decode_escaped_text(raw_data)?,
    };
    if bytes.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(format!(
            "UDP payload length {} bytes exceeds maximum {} bytes",
            bytes.len(),
            MAX_UDP_PAYLOAD_BYTES
        ));
    }
    if let Some(pad_to) = min_pad_bytes.filter(|&p| p > 0) {
        let target_len = usize::from(pad_to);
        if target_len > MAX_UDP_PAYLOAD_BYTES {
            return Err(format!(
                "UDP minimum padding {target_len} bytes exceeds maximum {MAX_UDP_PAYLOAD_BYTES} bytes"
            ));
        }
        if bytes.len() < target_len {
            bytes.resize(target_len, 0);
        }
    }
    Ok(bytes)
}

fn decode_hex_bytes(raw_data: &str) -> Result<Vec<u8>, String> {
    let mut nibbles = String::new();
    for segment in raw_data.split(|c: char| c.is_ascii_whitespace() || c == ':' || c == ',') {
        if segment.is_empty() {
            continue;
        }
        let cleaned = segment
            .strip_prefix("0x")
            .or_else(|| segment.strip_prefix("0X"))
            .unwrap_or(segment);
        for ch in cleaned.chars() {
            if ch.is_ascii_hexdigit() {
                nibbles.push(ch);
            } else {
                return Err(format!(
                    "Invalid hexadecimal character '{ch}' in UDP payload"
                ));
            }
        }
    }
    if !nibbles.len().is_multiple_of(2) {
        return Err(format!(
            "Odd number of hexadecimal digits ({}) in UDP payload",
            nibbles.len()
        ));
    }
    let byte_count = nibbles.len() / 2;
    if byte_count > MAX_UDP_PAYLOAD_BYTES {
        return Err(format!(
            "UDP hex payload length {byte_count} bytes exceeds maximum {MAX_UDP_PAYLOAD_BYTES} bytes"
        ));
    }
    let mut out = Vec::with_capacity(byte_count);
    let raw = nibbles.as_bytes();
    let (pairs, _) = raw.as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid UTF-8 in hex buffer".to_string())?;
        let val = u8::from_str_radix(s, 16)
            .map_err(|_| format!("Invalid hexadecimal byte '{s}' in UDP payload"))?;
        out.push(val);
    }
    Ok(out)
}

fn decode_escaped_text(raw_data: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw_data.len());
    let mut chars = raw_data.chars();
    let mut utf8_buf = [0u8; 4];

    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.extend_from_slice(ch.encode_utf8(&mut utf8_buf).as_bytes());
        } else {
            match chars.next() {
                Some('r') => out.push(b'\r'),
                Some('n') => out.push(b'\n'),
                Some('t') => out.push(b'\t'),
                Some('0') => out.push(0),
                Some('\\') => out.push(b'\\'),
                Some('x' | 'X') => {
                    let h1 = chars.next();
                    let h2 = chars.next();
                    let (Some(c1), Some(c2)) = (h1, h2) else {
                        return Err(
                            "Incomplete \\xNN escape sequence in UDP text payload".to_string()
                        );
                    };
                    if !c1.is_ascii_hexdigit() || !c2.is_ascii_hexdigit() {
                        return Err(format!(
                            "Invalid hexadecimal escape '\\x{c1}{c2}' in UDP text payload"
                        ));
                    }
                    let hex_pair = [c1 as u8, c2 as u8];
                    let hex_str = std::str::from_utf8(&hex_pair).unwrap_or("00");
                    let byte = u8::from_str_radix(hex_str, 16)
                        .map_err(|_| format!("Invalid escape byte '\\x{hex_str}'"))?;
                    out.push(byte);
                }
                Some(other) => {
                    return Err(format!(
                        "Unsupported escape sequence '\\{other}' (use \\r, \\n, \\t, \\0, \\\\, or \\xNN)"
                    ));
                }
                None => {
                    return Err("Trailing backslash at end of UDP text payload".to_string());
                }
            }
        }
        if out.len() > MAX_UDP_PAYLOAD_BYTES {
            return Err(format!(
                "UDP text payload exceeds maximum {MAX_UDP_PAYLOAD_BYTES} bytes"
            ));
        }
    }
    Ok(out)
}

/// Formats decoded payload bytes into a compact side-by-side hex + ASCII dump preview.
#[must_use]
pub fn format_hex_ascii_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.is_empty() {
        return "(0 bytes)".to_string();
    }
    let shown = bytes.len().min(max_bytes);
    let mut out = String::new();
    for (row_idx, chunk) in bytes[..shown].chunks(16).enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        let offset = row_idx * 16;
        let _ = write!(out, "{offset:04x}: ");
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push('|');
        for &b in chunk {
            if b.is_ascii_graphic() || b == b' ' {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push('|');
    }
    if bytes.len() > shown {
        let _ = write!(out, "\n... ({} more bytes)", bytes.len() - shown);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_hex_text_escapes_and_padding() {
        let hex_bytes =
            decode_udp_payload(UdpPayloadEncoding::Hex, "0xC0 0a:0A, 0x0a 0a 08", Some(16))
                .unwrap();
        assert_eq!(hex_bytes.len(), 16);
        assert_eq!(&hex_bytes[..6], &[0xC0, 0x0A, 0x0A, 0x0A, 0x0A, 0x08]);
        assert!(hex_bytes[6..].iter().all(|&b| b == 0));

        let txt_bytes =
            decode_udp_payload(UdpPayloadEncoding::Text, r"PING\r\n\t\0\xfe\\", None).unwrap();
        assert_eq!(txt_bytes, b"PING\r\n\t\0\xfe\\");
    }

    #[test]
    fn rejects_invalid_hex_odd_nibbles_and_oversized_payloads() {
        assert!(decode_udp_payload(UdpPayloadEncoding::Hex, "abc", None).is_err());
        assert!(decode_udp_payload(UdpPayloadEncoding::Hex, "00 zz", None).is_err());
        assert!(decode_udp_payload(UdpPayloadEncoding::Text, r"\x1", None).is_err());
        assert!(decode_udp_payload(UdpPayloadEncoding::Text, r"\q", None).is_err());
        assert!(decode_udp_payload(UdpPayloadEncoding::Hex, "00", Some(65_508)).is_err());
    }

    #[test]
    fn validates_profile_names() {
        assert!(is_valid_udp_profile_name("quic_probe-01"));
        assert!(!is_valid_udp_profile_name(""));
        assert!(!is_valid_udp_profile_name("BadCase"));
        assert!(!is_valid_udp_profile_name("has space"));
        assert!(!is_valid_udp_profile_name("has@at"));
    }
}
