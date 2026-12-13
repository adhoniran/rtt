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

//go:build windows

package internal

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"
)

// windowsPlatform implementa PlatformInterface para Windows.
type windowsPlatform struct{}

func init() {
	Platform = &windowsPlatform{}
}

func (p *windowsPlatform) ProtoICMP() int {
	// No Windows, raw sockets ICMP usam protocolo 0 (IPPROTO_IP)
	// pois o filtro de ICMP é tratado pelo próprio stack.
	return 0
}

func (p *windowsPlatform) SoRcvTimeo() int {
	// SO_RCVTIMEO no winsock2
	return 0x1006
}

func (p *windowsPlatform) SetSocketOptions(fd uintptr, cfg *AppConfig) error {
	if cfg.TTL > 0 {
		if cfg.IPv6 {
			if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, cfg.TTL); err != nil {
				return fmt.Errorf("set IPv6 hop limit: %w", err)
			}
		} else {
			if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, cfg.TTL); err != nil {
				return fmt.Errorf("set IPv4 TTL: %w", err)
			}
		}
	}
	if cfg.MTU && !cfg.IPv6 {
		// No Windows, MTU Discovery é controlado via IP_DONTFRAGMENT (WinSock2 = 14 / 0xE).
		// A constante windows.IP_DONTFRAGMENT não existe no pacote golang.org/x/sys/windows,
		// por isso usamos o valor numérico diretamente conforme definido em ws2ipdef.h.
		const IP_DONTFRAGMENT = 14
		if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, IP_DONTFRAGMENT, 1); err != nil {
			return fmt.Errorf("enable IPv4 don't-fragment: %w", err)
		}
	}
	return nil
}

func (p *windowsPlatform) SetTTLOnRawSocket(sock uintptr, ttl int) error {
	if err := windows.SetsockoptInt(windows.Handle(sock), windows.IPPROTO_IP, windows.IP_TTL, ttl); err != nil {
		return fmt.Errorf("set IPv4 TTL: %w", err)
	}
	return nil
}

func (p *windowsPlatform) ConfigurePinger(pinger interface{ SetPrivileged(bool) }) {
	// Use the unprivileged UDP-based ping mode instead of raw ICMP sockets.
	pinger.SetPrivileged(false)
}

func (p *windowsPlatform) PrivilegeHint() string {
	return "Note: This requires Administrator privileges.\n" +
		"Please run the command prompt as Administrator."
}

// makeTimeval constrói um syscall.Timeval a partir de um timeout em milissegundos.
// No Windows (winsock2), Sec e Usec são int32.
func makeTimeval(ms int) syscall.Timeval {
	return syscall.Timeval{
		Sec:  int32(ms / 1000),
		Usec: int32((ms % 1000) * 1000),
	}
}
