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

//! Cross-platform asynchronous ICMP engine (`AF_INET`/`AF_INET6` sockets on Unix, `IcmpSendEcho*` on Windows).

mod packet;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use packet::{build_icmp_echo_packet, parse_echo_reply};

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn sockaddr_storage_to_ip(
    storage: &libc::sockaddr_storage,
    namelen: libc::socklen_t,
) -> Option<IpAddr> {
    unix::sockaddr_storage_to_ip(storage, namelen)
}

/// Converts the raw `[u16; 8]` words copied out of a packed Windows `IPV6_ADDRESS_EX`
/// struct into an [`Ipv6Addr`] without taking an unaligned reference.
#[cfg(any(windows, test))]
pub(crate) fn ipv6_ex_words_to_addr(sin6_addr: [u16; 8]) -> Ipv6Addr {
    let mut bytes = [0u8; 16];
    for (i, word) in sin6_addr.iter().enumerate() {
        let raw = word.to_ne_bytes();
        bytes[i * 2] = raw[0];
        bytes[i * 2 + 1] = raw[1];
    }
    Ipv6Addr::from(bytes)
}

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Parameters controlling a single ICMP echo probe.
#[derive(Debug, Clone)]
pub struct IcmpRequestConfig {
    /// Maximum duration to wait for an echo reply.
    pub timeout: Duration,
    /// Echo payload size in bytes.
    pub buffer_size: usize,
    /// Optional explicit IPv4 TTL or IPv6 Hop Limit.
    pub ttl: Option<u8>,
    /// Sets the IPv4 Don't Fragment (`DF`) flag when supported (and IPv6 PMTUD when enabled).
    pub dont_fragment: bool,
    /// Optional local IPv4 source interface address.
    pub source_ipv4: Option<Ipv4Addr>,
    /// Optional local IPv6 source interface address.
    pub source_ipv6: Option<Ipv6Addr>,
    /// Optional OS interface index resolved from `source_interface`.
    pub interface_index: Option<u32>,
    /// Optional interface name passed to Unix subprocess fallbacks (`ping -I <iface>`).
    pub source_interface: Option<String>,
    /// Optional IPv6 link-local destination scope ID resolved from `%zone` or `interface_index`.
    pub target_scope_id: Option<u32>,
}

/// Result produced by an ICMP or TCP ping probe.
#[derive(Debug, Clone)]
pub struct IcmpOutcome {
    /// Whether the probe received a positive reply within `timeout`.
    pub succeeded: bool,
    /// Short outcome label (`Succeeded`, `Timed out`, or platform error text).
    pub status_text: String,
    /// Measured round-trip latency in microseconds when `succeeded` is `true`.
    pub rtt_us: Option<u64>,
    /// Reported reply TTL or Hop Limit when available.
    pub ttl: Option<u8>,
    /// IP address reported as the reply sender.
    pub reply_ip: Option<IpAddr>,
}

impl IcmpOutcome {
    /// Constructs a failed probe outcome carrying an error description.
    pub(crate) fn failure(status_text: impl Into<String>) -> Self {
        Self {
            succeeded: false,
            status_text: status_text.into(),
            rtt_us: None,
            ttl: None,
            reply_ip: None,
        }
    }

    /// Constructs a standard timeout failure outcome.
    pub(crate) fn timed_out() -> Self {
        Self::failure("Timed out")
    }
}

/// Cross-platform asynchronous ICMP engine (`AF_INET`/`AF_INET6` sockets on Unix, `IcmpSendEcho*` on Windows).
#[cfg(unix)]
pub struct IcmpEngine(unix::UnixIcmpEngine);

/// Cross-platform asynchronous ICMP engine (`AF_INET`/`AF_INET6` sockets on Unix, `IcmpSendEcho*` on Windows).
#[cfg(windows)]
pub struct IcmpEngine(windows::WindowsIcmpEngine);

impl IcmpEngine {
    /// Creates a new platform-specific ICMP engine instance.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(unix)]
        {
            Self(unix::UnixIcmpEngine::new())
        }
        #[cfg(windows)]
        {
            Self(windows::WindowsIcmpEngine::new())
        }
    }

    /// Sends one echo probe to `target` using `cfg` and waits for the reply or timeout.
    pub async fn ping(&self, target: IpAddr, cfg: &IcmpRequestConfig) -> IcmpOutcome {
        self.0.ping(target, cfg).await
    }
}

impl Default for IcmpEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet::internet_checksum;

    #[test]
    fn checksum_and_packet_roundtrip() {
        let mut pkt = build_icmp_echo_packet(false, 0x1234, 42, 32, Some(0xAABB_CCDD_1122_3344));
        assert_eq!(internet_checksum(&pkt), 0);
        // Simulate reply by changing Echo Request type 8 -> Echo Reply type 0.
        pkt[0] = 0;
        let parsed = parse_echo_reply(false, false, &pkt).expect("valid echo reply");
        assert_eq!(parsed.0, 42);
        assert_eq!(parsed.1, Some(0xAABB_CCDD_1122_3344));

        // Verify IPv6 Echo Request/Reply roundtrip (type 128 -> type 129).
        let mut v6_pkt = build_icmp_echo_packet(true, 0xABCD, 9, 24, Some(0x1122_3344_5566_7788));
        assert_eq!(v6_pkt[0], 128);
        v6_pkt[0] = 129;
        let v6_parsed = parse_echo_reply(true, false, &v6_pkt).expect("valid v6 reply");
        assert_eq!(v6_parsed, (9, Some(0x1122_3344_5566_7788), None));

        // Verify IPv4 RAW socket header stripping extracts TTL at IPv4 byte 8.
        let mut raw = vec![0u8; 20];
        raw[0] = 0x45;
        raw[8] = 57;
        raw[9] = 1;
        raw.extend_from_slice(&pkt);
        let raw_parsed = parse_echo_reply(false, true, &raw).expect("valid raw reply");
        assert_eq!(raw_parsed.0, 42);
        assert_eq!(raw_parsed.2, Some(57));
    }

    #[cfg(unix)]
    #[test]
    fn sockaddr_and_cmsg_guards_reject_truncated_or_null_inputs() {
        // SAFETY: all-zero `sockaddr_storage` and `msghdr` are valid POD values for negative checks.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        storage.ss_family = libc::AF_INET as libc::sa_family_t;
        assert!(unix::sockaddr_storage_to_ip(&storage, 4).is_none());
        assert_eq!(
            unix::sockaddr_storage_to_ip(
                &storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            ),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );

        // SAFETY: zero-initialized `msghdr` with null `msg_control` and `MSG_CTRUNC`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        assert!(unix::extract_ttl_from_cmsg(&msg).is_none());
        msg.msg_flags = libc::MSG_CTRUNC;
        assert!(unix::extract_ttl_from_cmsg(&msg).is_none());
    }

    #[test]
    fn ipv6_ex_words_to_addr_preserves_network_byte_order() {
        let raw_octets: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0x85, 0xa3, 0x00, 0x00, 0x00, 0x00, 0x8a, 0x2e, 0x03, 0x70,
            0x73, 0x34,
        ];
        let mut words = [0u16; 8];
        for (i, chunk) in raw_octets.as_chunks::<2>().0.iter().enumerate() {
            words[i] = u16::from_ne_bytes(*chunk);
        }
        assert_eq!(ipv6_ex_words_to_addr(words), Ipv6Addr::from(raw_octets));
    }
}
