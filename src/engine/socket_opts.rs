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

//! Cross-platform socket options shared across TCP, UDP, and traceroute probes.

use socket2::SockRef;

/// Binds an IPv4 socket to a specific OS interface index (`SO_BINDTODEVICE` / `IP_UNICAST_IF`).
pub(crate) fn apply_interface_index_v4(
    sref: &SockRef<'_>,
    iface_idx: Option<u32>,
) -> std::io::Result<()> {
    let Some(nz) = iface_idx.and_then(std::num::NonZeroU32::new) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        match sref.bind_device_by_index_v4(Some(nz)) {
            Ok(()) => Ok(()),
            Err(err) => {
                #[cfg(target_os = "linux")]
                if err.raw_os_error() == Some(libc::EPERM) {
                    use std::os::fd::AsRawFd;
                    let be_idx = nz.get().to_be();
                    // SAFETY: `sref` owns a valid open fd; `IP_UNICAST_IF` takes 4-byte `be_idx`.
                    let rc = unsafe {
                        libc::setsockopt(
                            sref.as_raw_fd(),
                            libc::IPPROTO_IP,
                            libc::IP_UNICAST_IF,
                            (&raw const be_idx).cast(),
                            std::mem::size_of::<u32>() as libc::socklen_t,
                        )
                    };
                    if rc == 0 {
                        return Ok(());
                    }
                    return Err(std::io::Error::last_os_error());
                }
                Err(err)
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP, setsockopt};
        let raw_idx = nz.get().to_be();
        // SAFETY: `sref` wraps an open WinSock socket; `raw_idx` matches 4-byte `IP_UNICAST_IF` option.
        let rc = unsafe {
            setsockopt(
                sref.as_raw_socket() as _,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const raw_idx).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Binds an IPv6 socket to a specific OS interface index (`IPV6_UNICAST_IF` / `bind_device_by_index_v6`).
pub(crate) fn apply_interface_index_v6(
    sref: &SockRef<'_>,
    iface_idx: Option<u32>,
) -> std::io::Result<()> {
    let Some(nz) = iface_idx.and_then(std::num::NonZeroU32::new) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        match sref.bind_device_by_index_v6(Some(nz)) {
            Ok(()) => Ok(()),
            Err(err) => {
                #[cfg(target_os = "linux")]
                if err.raw_os_error() == Some(libc::EPERM) {
                    use std::os::fd::AsRawFd;
                    let raw_idx = nz.get() as libc::c_int;
                    // SAFETY: `sref` owns a valid open fd; `IPV6_UNICAST_IF` takes `c_int`.
                    let rc = unsafe {
                        libc::setsockopt(
                            sref.as_raw_fd(),
                            libc::IPPROTO_IPV6,
                            libc::IPV6_UNICAST_IF,
                            (&raw const raw_idx).cast(),
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        )
                    };
                    if rc == 0 {
                        return Ok(());
                    }
                    return Err(std::io::Error::last_os_error());
                }
                Err(err)
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt};
        let raw_idx = nz.get();
        // SAFETY: `sref` wraps an open WinSock socket; `raw_idx` matches 4-byte `IPV6_UNICAST_IF` option.
        let rc = unsafe {
            setsockopt(
                sref.as_raw_socket() as _,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&raw const raw_idx).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Enables IPv4 Don't Fragment / Path MTU Discovery on the socket where supported by the OS.
pub(crate) fn apply_dont_fragment_v4(sref: &SockRef<'_>) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let val = libc::IP_PMTUDISC_DO;
        // SAFETY: `sref` owns a valid open fd; `val` is `c_int`.
        unsafe {
            libc::setsockopt(
                sref.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                (&raw const val).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        const IP_DONTFRAG: libc::c_int = 28;
        let val: libc::c_int = 1;
        // SAFETY: `sref` owns a valid open fd; `val` is `c_int`.
        unsafe {
            libc::setsockopt(
                sref.as_raw_fd(),
                libc::IPPROTO_IP,
                IP_DONTFRAG,
                (&raw const val).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IP_DONTFRAGMENT, IPPROTO_IP, setsockopt};
        let val: u32 = 1;
        // SAFETY: `sref` owns a valid WinSock socket; `val` matches 4-byte `IP_DONTFRAGMENT`.
        unsafe {
            setsockopt(
                sref.as_raw_socket() as _,
                IPPROTO_IP,
                IP_DONTFRAGMENT,
                (&raw const val).cast::<u8>(),
                std::mem::size_of::<u32>() as i32,
            );
        }
    }
}

/// Enables IPv6 Don't Fragment / Path MTU Discovery on the socket where supported by the OS.
pub(crate) fn apply_dont_fragment_v6(sref: &SockRef<'_>) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let val = libc::IPV6_PMTUDISC_DO;
        // SAFETY: `sref` owns a valid open fd; `val` is `c_int`.
        unsafe {
            libc::setsockopt(
                sref.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                (&raw const val).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        const IPV6_DONTFRAG: libc::c_int = 62;
        let val: libc::c_int = 1;
        // SAFETY: `sref` owns a valid open fd; `val` is `c_int`.
        unsafe {
            libc::setsockopt(
                sref.as_raw_fd(),
                libc::IPPROTO_IPV6,
                IPV6_DONTFRAG,
                (&raw const val).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IPPROTO_IPV6, IPV6_MTU_DISCOVER, setsockopt,
        };
        let val: i32 = 1; // `IP_PMTUDISC_DO`
        // SAFETY: `sref` owns a valid WinSock socket; `val` matches 4-byte `IPV6_MTU_DISCOVER`.
        unsafe {
            setsockopt(
                sref.as_raw_socket() as _,
                IPPROTO_IPV6,
                IPV6_MTU_DISCOVER,
                (&raw const val).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            );
        }
    }
}
