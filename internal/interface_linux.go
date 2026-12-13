// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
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

//go:build linux

package internal

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// linuxPlatform implementa PlatformInterface para Linux.
type linuxPlatform struct{}

func init() {
	Platform = &linuxPlatform{}
}

func (p *linuxPlatform) ProtoICMP() int {
	return unix.IPPROTO_ICMP
}

func (p *linuxPlatform) SoRcvTimeo() int {
	return unix.SO_RCVTIMEO
}

func (p *linuxPlatform) SetSocketOptions(fd uintptr, cfg *AppConfig) error {
	if cfg.TTL > 0 {
		if cfg.IPv6 {
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, cfg.TTL); err != nil {
				return fmt.Errorf("set IPv6 hop limit: %w", err)
			}
		} else {
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, cfg.TTL); err != nil {
				return fmt.Errorf("set IPv4 TTL: %w", err)
			}
		}
	}
	if cfg.MTU && !cfg.IPv6 {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO); err != nil {
			return fmt.Errorf("enable IPv4 path MTU discovery: %w", err)
		}
	} else if cfg.MTU && cfg.IPv6 {
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO); err != nil {
			return fmt.Errorf("enable IPv6 path MTU discovery: %w", err)
		}
	}
	return nil
}

func (p *linuxPlatform) SetTTLOnRawSocket(sock uintptr, ttl int) error {
	if err := unix.SetsockoptInt(int(sock), unix.IPPROTO_IP, unix.IP_TTL, ttl); err != nil {
		return fmt.Errorf("set IPv4 TTL: %w", err)
	}
	return nil
}

func (p *linuxPlatform) ConfigurePinger(_ interface{ SetPrivileged(bool) }) {
	// No Linux, o pinger usa ICMP sem privilégios via /proc/sys/net/ipv4/ping_group_range.
	// SetPrivileged não é necessário.
}

func (p *linuxPlatform) PrivilegeHint() string {
	exe := os.Args[0]
	return fmt.Sprintf(
		"Note: This requires root/sudo privileges or CAP_NET_RAW capability.\n"+
			"Run with:      sudo %s\n"+
			"Or set cap:    sudo setcap cap_net_raw+ep %s",
		exe, exe,
	)
}

// makeTimeval constrói um syscall.Timeval a partir de um timeout em milissegundos.
// No Linux, Sec e Usec são int64.
func makeTimeval(ms int) syscall.Timeval {
	return syscall.Timeval{
		Sec:  int64(ms / 1000),
		Usec: int64((ms % 1000) * 1000),
	}
}
