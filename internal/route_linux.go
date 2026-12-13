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
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const linuxExtendedErrorSize = 16

type linuxRouteError struct {
	errno  uint32
	origin uint8
	typ    uint8
	code   uint8
	source net.IP
	ipv6   bool
}

func TraceRoute(ctx context.Context, cfg *AppConfig, measureTime bool, reporter RouteReporter) error {
	family := "IPv4"
	if cfg.IPv6 {
		family = "IPv6"
	}
	reportRoute(reporter, RouteEvent{Kind: RouteStarted, Target: cfg.Target, MaxHops: cfg.MaxHops, Description: fmt.Sprintf("UDP %s, unprivileged Linux", family)})

	destAddr, err := net.ResolveIPAddr(routeIPNetwork(cfg), cfg.Target)
	if err != nil {
		return fmt.Errorf("resolve traceroute target: %w", err)
	}
	destination, err := resolveRouteDestination(destAddr, cfg.Interface, cfg.IPv6)
	if err != nil {
		return err
	}
	if destination.Interface != nil {
		if _, err := routeSourceAddress(destination.Interface, destination.IP); err != nil {
			return fmt.Errorf("select source address for traceroute interface %q: %w", destination.Interface.Name, err)
		}
	}

	timeout := time.Duration(cfg.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		select {
		case <-ctx.Done():
			reportRoute(reporter, RouteEvent{Kind: RouteCancelled})
			return nil
		default:
		}

		results, err := runRouteProbes(ctx, func(probe int) (net.IP, bool, error) {
			port := cfg.Port
			if port == 0 {
				port = 33434 + ttl*routeProbesPerHop + probe
			}
			if cfg.IPv6 {
				return probeRouteHopWithDestination(ctx, destination, port, ttl, timeout, true)
			}
			return probeRouteHopWithDestination(ctx, destination, port, ttl, timeout, false)
		})
		if err != nil {
			if ctx.Err() != nil {
				reportRoute(reporter, RouteEvent{Kind: RouteCancelled})
				return nil
			}
			return fmt.Errorf("run traceroute hop %d: %w", ttl, err)
		}
		reportRoute(reporter, RouteEvent{Kind: RouteHop, Target: cfg.Target, Hop: ttl, Probes: routeEventProbes(results), MeasureTime: measureTime})

		reached := false
		for _, result := range results {
			reached = reached || result.reached
		}
		if reached {
			reportRoute(reporter, RouteEvent{Kind: RouteReached})
			return nil
		}
	}
	return nil
}

func probeRouteHop(ctx context.Context, destination net.IP, port, ttl int, timeout time.Duration) (net.IP, bool, error) {
	return probeRouteHopForFamily(ctx, destination, port, ttl, timeout, false)
}

func probeRouteHopIPv6(ctx context.Context, destination net.IP, port, ttl int, timeout time.Duration) (net.IP, bool, error) {
	return probeRouteHopForFamily(ctx, destination, port, ttl, timeout, true)
}

func probeRouteHopForFamily(ctx context.Context, destination net.IP, port, ttl int, timeout time.Duration, ipv6 bool) (hopIP net.IP, reached bool, probeErr error) {
	return probeRouteHopWithDestination(ctx, routeDestination{IP: destination}, port, ttl, timeout, ipv6)
}

func probeRouteHopWithDestination(ctx context.Context, destination routeDestination, port, ttl int, timeout time.Duration, ipv6 bool) (hopIP net.IP, reached bool, probeErr error) {
	domain, protocolLevel, errorOption, hopLimitOption := unix.AF_INET, unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_TTL
	if ipv6 {
		domain, protocolLevel, errorOption, hopLimitOption = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_UNICAST_HOPS
	}
	fd, err := unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return nil, false, fmt.Errorf("create UDP socket: %w", err)
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			probeErr = errors.Join(probeErr, fmt.Errorf("close UDP route probe socket: %w", err))
		}
	}()

	if err := unix.SetsockoptInt(fd, protocolLevel, errorOption, 1); err != nil {
		return nil, false, fmt.Errorf("enable IP_RECVERR: %w", err)
	}
	if err := unix.SetsockoptInt(fd, protocolLevel, hopLimitOption, ttl); err != nil {
		return nil, false, fmt.Errorf("set hop limit: %w", err)
	}
	if destination.Interface != nil {
		level, option, value, err := linuxRouteInterfaceOption(ipv6, destination.Interface.Index)
		if err != nil {
			return nil, false, err
		}
		if err := unix.SetsockoptInt(fd, level, option, value); err != nil {
			return nil, false, fmt.Errorf("select traceroute interface %q: %w", destination.Interface.Name, err)
		}
	}

	var destAddr unix.Sockaddr
	if ipv6 {
		destAddr6 := &unix.SockaddrInet6{Port: port}
		copy(destAddr6.Addr[:], destination.IP.To16())
		if destination.Zone != "" {
			if destination.Interface == nil {
				return nil, false, fmt.Errorf("IPv6 destination zone %q has no resolved interface", destination.Zone)
			}
			destAddr6.ZoneId = linuxRouteScopeID(destination)
		}
		destAddr = destAddr6
	} else {
		destAddr4 := &unix.SockaddrInet4{Port: port}
		copy(destAddr4.Addr[:], destination.IP.To4())
		destAddr = destAddr4
	}
	if err := unix.Sendto(fd, []byte("rtt-traceroute"), 0, destAddr); err != nil {
		return nil, false, fmt.Errorf("send UDP probe: %w", err)
	}

	deadline := time.Now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false, nil
		}
		pollTimeout := int(remaining / time.Millisecond)
		if pollTimeout < 1 {
			pollTimeout = 1
		} else if pollTimeout > 100 {
			pollTimeout = 100
		}

		pollFDs := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLERR | unix.POLLIN}}
		if _, err := unix.Poll(pollFDs, pollTimeout); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, false, fmt.Errorf("wait for probe response: %w", err)
		}

		if pollFDs[0].Revents&unix.POLLERR != 0 {
			errorInfo, found, err := receiveLinuxRouteError(fd)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
					continue
				}
				return nil, false, fmt.Errorf("read probe error: %w", err)
			}
			origin := uint8(unix.SO_EE_ORIGIN_ICMP)
			if ipv6 {
				origin = uint8(unix.SO_EE_ORIGIN_ICMP6)
			}
			if found && errorInfo.ipv6 == ipv6 && errorInfo.origin == origin && errorInfo.source != nil {
				if (!ipv6 && errorInfo.typ == uint8(ipv4.ICMPTypeTimeExceeded)) || (ipv6 && errorInfo.typ == 3) {
					return errorInfo.source, false, nil
				}
				if (!ipv6 && errorInfo.typ == uint8(ipv4.ICMPTypeDestinationUnreachable)) || (ipv6 && errorInfo.typ == 1) {
					return errorInfo.source, errorInfo.source.Equal(destination.IP), nil
				}
			}
		}

		if pollFDs[0].Revents&unix.POLLIN != 0 {
			_, from, err := unix.Recvfrom(fd, make([]byte, 512), unix.MSG_DONTWAIT)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
					continue
				}
				return nil, false, fmt.Errorf("read UDP response: %w", err)
			}
			if addr, ok := from.(*unix.SockaddrInet4); ok {
				fromIP := net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
				return fromIP, fromIP.Equal(destination.IP), nil
			}
			if addr, ok := from.(*unix.SockaddrInet6); ok {
				fromIP := net.IP(addr.Addr[:])
				return fromIP, fromIP.Equal(destination.IP), nil
			}
		}
	}
}

func linuxRouteInterfaceOption(ipv6 bool, index int) (level, option, value int, err error) {
	if index < 1 {
		return 0, 0, 0, fmt.Errorf("interface index must be greater than zero")
	}
	level, option = unix.IPPROTO_IP, unix.IP_UNICAST_IF
	if ipv6 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF
	}

	var networkOrder [4]byte
	binary.BigEndian.PutUint32(networkOrder[:], uint32(index))
	value = int(binary.NativeEndian.Uint32(networkOrder[:]))
	return level, option, value, nil
}

func linuxRouteScopeID(destination routeDestination) uint32 {
	if destination.Zone == "" || destination.Interface == nil {
		return 0
	}
	return uint32(destination.Interface.Index)
}

func receiveLinuxRouteError(fd int) (linuxRouteError, bool, error) {
	data := make([]byte, 512)
	control := make([]byte, 512)
	_, controlLen, _, _, err := unix.Recvmsg(fd, data, control, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if err != nil {
		return linuxRouteError{}, false, err
	}

	messages, err := unix.ParseSocketControlMessage(control[:controlLen])
	if err != nil {
		return linuxRouteError{}, false, err
	}
	for _, message := range messages {
		ipv6 := message.Header.Level == unix.IPPROTO_IPV6 && message.Header.Type == unix.IPV6_RECVERR
		if !ipv6 && (message.Header.Level != unix.IPPROTO_IP || message.Header.Type != unix.IP_RECVERR) {
			continue
		}
		payload := message.Data
		if len(payload) < linuxExtendedErrorSize {
			continue
		}

		errorInfo := linuxRouteError{
			errno:  binary.NativeEndian.Uint32(payload[0:4]),
			origin: payload[4],
			typ:    payload[5],
			code:   payload[6],
			ipv6:   ipv6,
		}
		if ipv6 && len(payload) >= linuxExtendedErrorSize+24 && binary.NativeEndian.Uint16(payload[linuxExtendedErrorSize:linuxExtendedErrorSize+2]) == unix.AF_INET6 {
			addressOffset := linuxExtendedErrorSize + 8
			errorInfo.source = net.IP(payload[addressOffset : addressOffset+16])
		} else if !ipv6 && len(payload) >= linuxExtendedErrorSize+8 && binary.NativeEndian.Uint16(payload[linuxExtendedErrorSize:linuxExtendedErrorSize+2]) == unix.AF_INET {
			addressOffset := linuxExtendedErrorSize + 4
			errorInfo.source = net.IPv4(payload[addressOffset], payload[addressOffset+1], payload[addressOffset+2], payload[addressOffset+3])
		}
		return errorInfo, true, nil
	}
	return linuxRouteError{}, false, nil
}
