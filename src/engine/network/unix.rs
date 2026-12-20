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

//! Unix (`getnameinfo` / `getifaddrs`) network helpers.

use super::LocalInterfaceInfo;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub(crate) fn reverse_dns_blocking(ip: IpAddr) -> Option<String> {
    let mut host_buf = [0 as libc::c_char; 256];
    // SAFETY: `sa` has exact `sockaddr_in`/`sockaddr_in6` layout matching `socklen_t`; `host_buf` is writable for `len` bytes.
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    },
                    sin_zero: [0; 8],
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                };
                libc::getnameinfo(
                    (&raw const sa).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    sin6_scope_id: 0,
                    #[cfg(any(
                        target_os = "macos",
                        target_os = "freebsd",
                        target_os = "openbsd",
                        target_os = "netbsd",
                        target_os = "dragonfly"
                    ))]
                    sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                };
                libc::getnameinfo(
                    (&raw const sa).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc == 0 {
        let bytes: [u8; 256] = host_buf.map(|c| c as u8);
        if let Ok(cstr) = std::ffi::CStr::from_bytes_until_nul(&bytes) {
            let s = cstr.to_string_lossy().into_owned();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

pub(crate) fn collect_unix_interfaces() -> Vec<LocalInterfaceInfo> {
    struct IfAddrsGuard(*mut libc::ifaddrs);
    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `libc::getifaddrs` and is freed once.
                unsafe {
                    libc::freeifaddrs(self.0);
                }
            }
        }
    }

    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a newly allocated linked list into `&mut ifap` on success (`0`).
    let rc = unsafe { libc::getifaddrs(&raw mut ifap) };
    if rc != 0 || ifap.is_null() {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(ifap);
    let mut map: BTreeMap<String, LocalInterfaceInfo> = BTreeMap::new();
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the OS-allocated `ifaddrs` list.
        let node = unsafe { std::ptr::read_unaligned(cur) };
        if !node.ifa_name.is_null() {
            // SAFETY: `ifa_name` is a valid C string for the lifetime of `ifap`.
            let name = unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: `ifa_name` is a valid NUL-terminated C string.
            let index = unsafe { libc::if_nametoindex(node.ifa_name) };
            let entry = map
                .entry(name.clone())
                .or_insert_with(|| LocalInterfaceInfo {
                    name,
                    index,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                });
            if entry.index == 0 && index > 0 {
                entry.index = index;
            }
            if !node.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` points to a valid `libc::sockaddr` header.
                let sa_hdr = unsafe { std::ptr::read_unaligned(node.ifa_addr) };
                match sa_hdr.sa_family as i32 {
                    libc::AF_INET => {
                        // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in`.
                        let sin = unsafe {
                            std::ptr::read_unaligned(node.ifa_addr.cast::<libc::sockaddr_in>())
                        };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !entry.ipv4.contains(&ip) {
                            entry.ipv4.push(ip);
                        }
                    }
                    libc::AF_INET6 => {
                        // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6`.
                        let sin6 = unsafe {
                            std::ptr::read_unaligned(node.ifa_addr.cast::<libc::sockaddr_in6>())
                        };
                        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !entry.ipv6.contains(&ip) {
                            entry.ipv6.push(ip);
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = node.ifa_next;
    }
    let _ = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    map.into_values().collect()
}
