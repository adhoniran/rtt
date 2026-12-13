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
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const darwinIPStripHeader = 0x17

type darwinRouteConn struct {
	packetConn net.PacketConn
	icmpConn   *icmp.PacketConn
	ipv4Conn   *ipv4.PacketConn
	ipv6Conn   *ipv6.PacketConn
}

func TraceRoute(ctx context.Context, cfg *AppConfig, measureTime bool, reporter RouteReporter) (runErr error) {
	protocol := "ICMP"
	network := "udp4"
	listenAddress := "0.0.0.0"
	if cfg.IPv6 {
		protocol = "ICMPv6"
		network = "udp6"
		listenAddress = "::"
	}
	reportRoute(reporter, RouteEvent{Kind: RouteStarted, Target: cfg.Target, MaxHops: cfg.MaxHops, Description: fmt.Sprintf("%s, unprivileged macOS", protocol)})

	destination, err := net.ResolveIPAddr(routeIPNetwork(cfg), cfg.Target)
	if err != nil {
		return fmt.Errorf("resolve traceroute target: %w", err)
	}
	routeTarget, err := resolveRouteDestination(destination, cfg.Interface, cfg.IPv6)
	if err != nil {
		return err
	}
	if routeTarget.Interface != nil {
		if _, err := routeSourceAddress(routeTarget.Interface, routeTarget.IP); err != nil {
			return fmt.Errorf("select source address for traceroute interface %q: %w", routeTarget.Interface.Name, err)
		}
	}

	conn, err := listenDarwinRouteConn(network, listenAddress, darwinRouteSocketInterface(routeTarget), cfg.IPv6)
	if err != nil {
		return fmt.Errorf("create unprivileged ICMP socket: %w", err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close ICMP route socket: %w", err))
		}
	}()

	timeout := time.Duration(cfg.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	sequenceBase := int(time.Now().UnixNano()) & 0xffff
	identifier := os.Getpid() & 0xffff

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		if ctx.Err() != nil {
			reportRoute(reporter, RouteEvent{Kind: RouteCancelled})
			return nil
		}

		results, err := runRouteProbes(ctx, func(probe int) (net.IP, bool, error) {
			sequence := (sequenceBase + ttl*routeProbesPerHop + probe) & 0xffff
			return probeDarwinRouteHopWithDestination(ctx, conn, routeTarget, identifier, sequence, ttl, timeout, cfg.IPv6)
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

func probeDarwinRouteHop(ctx context.Context, conn *icmp.PacketConn, destination net.IP, identifier, sequence, ttl int, timeout time.Duration) (net.IP, bool, error) {
	return probeDarwinRouteHopForFamily(ctx, conn, destination, identifier, sequence, ttl, timeout, false)
}

func probeDarwinRouteHopForFamily(ctx context.Context, conn *icmp.PacketConn, destination net.IP, identifier, sequence, ttl int, timeout time.Duration, ipv6Enabled bool) (net.IP, bool, error) {
	return probeDarwinRouteHopWithDestination(ctx, &darwinRouteConn{
		icmpConn: conn,
		ipv4Conn: conn.IPv4PacketConn(),
		ipv6Conn: conn.IPv6PacketConn(),
	}, routeDestination{IP: destination}, identifier, sequence, ttl, timeout, ipv6Enabled)
}

func probeDarwinRouteHopWithDestination(ctx context.Context, conn *darwinRouteConn, destination routeDestination, identifier, sequence, ttl int, timeout time.Duration, ipv6Enabled bool) (net.IP, bool, error) {
	protocol, echoType, replyType := 1, icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply)
	if ipv6Enabled {
		protocol = 58
		echoType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
		if err := conn.ipv6Conn.SetHopLimit(ttl); err != nil {
			return nil, false, fmt.Errorf("set hop limit: %w", err)
		}
	} else if err := conn.ipv4Conn.SetTTL(ttl); err != nil {
		return nil, false, fmt.Errorf("set hop limit: %w", err)
	}

	request := icmp.Message{
		Type: echoType,
		Code: 0,
		Body: &icmp.Echo{ID: identifier, Seq: sequence, Data: []byte("rtt-traceroute")},
	}
	packet, err := request.Marshal(nil)
	if err != nil {
		return nil, false, fmt.Errorf("build ICMP probe: %w", err)
	}
	if _, err := conn.writeTo(packet, darwinRouteAddress(destination, 0)); err != nil {
		return nil, false, fmt.Errorf("send ICMP probe: %w", err)
	}

	deadline := time.Now().Add(timeout)
	buffer := make([]byte, 1500)
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, false, nil
		}
		readDeadline := time.Now().Add(remaining)
		if remaining > 100*time.Millisecond {
			readDeadline = time.Now().Add(100 * time.Millisecond)
		}
		if err := conn.setReadDeadline(readDeadline); err != nil {
			return nil, false, fmt.Errorf("set ICMP read deadline: %w", err)
		}

		n, peer, err := conn.readFrom(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return nil, false, fmt.Errorf("read ICMP response: %w", err)
		}
		messageBytes := stripDarwinIPv4Header(buffer[:n])
		message, err := icmp.ParseMessage(protocol, messageBytes)
		if err != nil {
			continue
		}
		peerIP, ok := peer.(*net.IPAddr)
		if !ok || peerIP.IP == nil {
			continue
		}

		switch body := message.Body.(type) {
		case *icmp.Echo:
			if message.Type == replyType && body.ID == identifier && body.Seq == sequence && string(body.Data) == "rtt-traceroute" && peerIP.IP.Equal(destination.IP) {
				return peerIP.IP, true, nil
			}
		case *icmp.TimeExceeded:
			if (!ipv6Enabled && icmpRouteQuoteMatches(body.Data, destination.IP, sequence)) || (ipv6Enabled && icmpv6RouteQuoteMatches(body.Data, destination.IP, identifier, sequence)) {
				return peerIP.IP, false, nil
			}
		case *icmp.DstUnreach:
			if (!ipv6Enabled && icmpRouteQuoteMatches(body.Data, destination.IP, sequence)) || (ipv6Enabled && icmpv6RouteQuoteMatches(body.Data, destination.IP, identifier, sequence)) {
				return peerIP.IP, false, nil
			}
		}
	}
}

func listenDarwinRouteConn(network, address string, iface *net.Interface, ipv6Enabled bool) (*darwinRouteConn, error) {
	if iface == nil {
		conn, err := icmp.ListenPacket(network, address)
		if err != nil {
			return nil, err
		}
		return &darwinRouteConn{
			icmpConn: conn,
			ipv4Conn: conn.IPv4PacketConn(),
			ipv6Conn: conn.IPv6PacketConn(),
		}, nil
	}

	family, protocol := unix.AF_INET, unix.IPPROTO_ICMP
	if ipv6Enabled {
		family, protocol = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, protocol)
	if err != nil {
		return nil, fmt.Errorf("create datagram ICMP socket: %w", err)
	}
	unix.CloseOnExec(fd)
	closeSocket := func(cause error) error {
		if closeErr := unix.Close(fd); closeErr != nil {
			return errors.Join(cause, fmt.Errorf("close ICMP socket: %w", closeErr))
		}
		return cause
	}

	if !ipv6Enabled {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, darwinIPStripHeader, 1); err != nil {
			return nil, closeSocket(fmt.Errorf("enable IPv4 ICMP header handling: %w", err))
		}
	}
	level, option, value, err := darwinRouteBindOption(ipv6Enabled, iface.Index)
	if err != nil {
		return nil, closeSocket(err)
	}
	if err := unix.SetsockoptInt(fd, level, option, value); err != nil {
		return nil, closeSocket(fmt.Errorf("bind ICMP socket to interface %q: %w", iface.Name, err))
	}

	var bindAddress unix.Sockaddr
	if ipv6Enabled {
		bindAddress = &unix.SockaddrInet6{}
	} else {
		bindAddress = &unix.SockaddrInet4{}
	}
	if err := unix.Bind(fd, bindAddress); err != nil {
		return nil, closeSocket(fmt.Errorf("bind ICMP socket: %w", err))
	}

	file := os.NewFile(uintptr(fd), "rtt-traceroute")
	if file == nil {
		return nil, closeSocket(errors.New("create ICMP socket file failed"))
	}
	packetConn, packetErr := net.FilePacketConn(file)
	fileErr := file.Close()
	if packetErr != nil || fileErr != nil {
		if packetConn != nil {
			fileErr = errors.Join(fileErr, packetConn.Close())
		}
		return nil, errors.Join(packetErr, fileErr)
	}

	conn := &darwinRouteConn{packetConn: packetConn}
	if ipv6Enabled {
		conn.ipv6Conn = ipv6.NewPacketConn(packetConn)
	} else {
		conn.ipv4Conn = ipv4.NewPacketConn(packetConn)
	}
	return conn, nil
}

func darwinRouteBindOption(ipv6Enabled bool, index int) (level, option, value int, err error) {
	if index < 1 {
		return 0, 0, 0, fmt.Errorf("interface index must be greater than zero")
	}
	if ipv6Enabled {
		return unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index, nil
	}
	return unix.IPPROTO_IP, unix.IP_BOUND_IF, index, nil
}

func darwinRouteSocketInterface(destination routeDestination) *net.Interface {
	// Darwin routes loopback targets through lo0; binding the ICMP socket to
	// that interface can suppress the local echo reply.
	if destination.IP.IsLoopback() {
		return nil
	}
	return destination.Interface
}

func darwinRouteAddress(destination routeDestination, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: destination.IP, Port: port, Zone: destination.Zone}
}

func (c *darwinRouteConn) Close() error {
	if c.icmpConn != nil {
		return c.icmpConn.Close()
	}
	return c.packetConn.Close()
}

func (c *darwinRouteConn) setReadDeadline(deadline time.Time) error {
	if c.icmpConn != nil {
		return c.icmpConn.SetReadDeadline(deadline)
	}
	return c.packetConn.SetReadDeadline(deadline)
}

func (c *darwinRouteConn) readFrom(buffer []byte) (int, net.Addr, error) {
	if c.icmpConn != nil {
		return c.icmpConn.ReadFrom(buffer)
	}
	if c.ipv4Conn != nil {
		n, _, peer, err := c.ipv4Conn.ReadFrom(buffer)
		return n, peer, err
	}
	return c.packetConn.ReadFrom(buffer)
}

func (c *darwinRouteConn) writeTo(packet []byte, destination net.Addr) (int, error) {
	if c.icmpConn != nil {
		return c.icmpConn.WriteTo(packet, destination)
	}
	return c.packetConn.WriteTo(packet, destination)
}

func stripDarwinIPv4Header(packet []byte) []byte {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return packet
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < 20 || headerLength > len(packet) {
		return packet
	}
	return packet[headerLength:]
}
