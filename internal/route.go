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

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const routeProbesPerHop = 3

func routeIPNetwork(cfg *AppConfig) string {
	if cfg.IPv6 {
		return "ip6"
	}
	return "ip4"
}

func routePeerIP(address net.Addr) (net.IP, bool) {
	switch peer := address.(type) {
	case *net.IPAddr:
		if peer == nil || peer.IP == nil {
			return nil, false
		}
		return append(net.IP(nil), peer.IP...), true
	case *net.UDPAddr:
		if peer == nil || peer.IP == nil {
			return nil, false
		}
		return append(net.IP(nil), peer.IP...), true
	default:
		return nil, false
	}
}

type routeProbeResult struct {
	hopIP   net.IP
	reached bool
	rtt     time.Duration
	err     error
}

func routeEventProbes(results []routeProbeResult) []RouteProbe {
	probes := make([]RouteProbe, len(results))
	for i, result := range results {
		probe := RouteProbe{Reached: result.reached, RTT: result.rtt, Err: result.err, Timeout: isRouteTimeout(result.err)}
		if result.hopIP != nil {
			probe.Address = result.hopIP.String()
		}
		probes[i] = probe
	}
	return probes
}

func runRouteProbes(ctx context.Context, probe func(int) (net.IP, bool, error)) ([]routeProbeResult, error) {
	results := make([]routeProbeResult, 0, routeProbesPerHop)
	for i := 0; i < routeProbesPerHop; i++ {
		if err := ctx.Err(); err != nil {
			return results, err
		}

		startTime := time.Now()
		hopIP, reached, err := probe(i)
		results = append(results, routeProbeResult{
			hopIP:   hopIP,
			reached: reached,
			rtt:     time.Since(startTime),
			err:     err,
		})
	}
	return results, nil
}

func isRouteTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

func icmpRouteQuoteMatches(packet []byte, destination net.IP, sequence int) bool {
	if len(packet) < 28 || packet[0]>>4 != 4 {
		return false
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || len(packet) < headerLength+8 || packet[9] != 1 {
		return false
	}
	if !net.IP(packet[16:20]).Equal(destination.To4()) {
		return false
	}
	message, err := icmp.ParseMessage(1, packet[headerLength:])
	if err != nil || message.Type != ipv4.ICMPTypeEcho {
		return false
	}
	echo, ok := message.Body.(*icmp.Echo)
	return ok && echo.Seq == sequence
}

func icmpv6RouteQuoteMatches(packet []byte, destination net.IP, identifier, sequence int) bool {
	if len(packet) < 48 || packet[0]>>4 != 6 || packet[6] != 58 {
		return false
	}
	if !net.IP(packet[24:40]).Equal(destination.To16()) {
		return false
	}
	message := packet[40:]
	return message[0] == 128 && message[1] == 0 &&
		int(binary.BigEndian.Uint16(message[4:6])) == identifier &&
		int(binary.BigEndian.Uint16(message[6:8])) == sequence
}
