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

//go:build darwin

package internal

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// darwinPlatform implementa PlatformInterface para macOS (Darwin).
type darwinPlatform struct{}

func init() {
	Platform = &darwinPlatform{}
}

func (p *darwinPlatform) ProtoICMP() int {
	return unix.IPPROTO_ICMP
}

func (p *darwinPlatform) SoRcvTimeo() int {
	return unix.SO_RCVTIMEO
}

func (p *darwinPlatform) SetSocketOptions(fd uintptr, cfg *AppConfig) error {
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
	// Nota: IP_MTU_DISCOVER é Linux-only e não existe no macOS/Darwin.
	// No macOS, Path MTU Discovery é gerenciado automaticamente pelo stack TCP/IP.
	// Para UDP/ICMP raw, usa-se IP_DONTFRAG (disponível a partir do macOS 10.6).
	if cfg.MTU && !cfg.IPv6 {
		// IP_DONTFRAG = 67 no macOS
		const IP_DONTFRAG = 67
		if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, IP_DONTFRAG, 1); err != nil {
			return fmt.Errorf("enable IPv4 don't-fragment: %w", err)
		}
	}
	return nil
}

func (p *darwinPlatform) SetTTLOnRawSocket(sock uintptr, ttl int) error {
	if err := unix.SetsockoptInt(int(sock), unix.IPPROTO_IP, unix.IP_TTL, ttl); err != nil {
		return fmt.Errorf("set IPv4 TTL: %w", err)
	}
	return nil
}

func (p *darwinPlatform) ConfigurePinger(pinger interface{ SetPrivileged(bool) }) {
	// No macOS, o pinger pode operar sem privilégios via SOCK_DGRAM ICMP
	// (suportado desde macOS 10.13 High Sierra).
	// SetPrivileged não é necessário por padrão.
}

func (p *darwinPlatform) PrivilegeHint() string {
	exe := os.Args[0]
	return fmt.Sprintf(
		"Note: This requires root/sudo privileges.\n"+
			"Run with: sudo %s",
		exe,
	)
}

// makeTimeval constrói um syscall.Timeval a partir de um timeout em milissegundos.
// No macOS/Darwin: Sec é int64, Usec é int32 (tipos mistos).
func makeTimeval(ms int) syscall.Timeval {
	return syscall.Timeval{
		Sec:  int64(ms / 1000),
		Usec: int32((ms % 1000) * 1000),
	}
}
