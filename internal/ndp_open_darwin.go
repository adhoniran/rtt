// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build darwin

package internal

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

type darwinNDPConn struct {
	conn   *icmp.PacketConn
	packet *ipv6.PacketConn
	iface  *net.Interface
	source netip.Addr
}

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", darwinNDPListenAddress(localIP, iface))
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("open raw ICMPv6 NDP socket: %w; %s", err, Platform.PrivilegeHint())
	}
	packet := conn.IPv6PacketConn()
	if packet == nil {
		_ = conn.Close()
		return nil, netip.Addr{}, fmt.Errorf("open raw ICMPv6 NDP socket: IPv6 packet connection is unavailable")
	}
	for _, configure := range []func() error{
		func() error { return packet.SetHopLimit(ndp.HopLimit) },
		func() error { return packet.SetMulticastHopLimit(ndp.HopLimit) },
		func() error { return packet.SetMulticastInterface(iface) },
		func() error { return packet.SetChecksum(true, 2) },
		func() error { return packet.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true) },
	} {
		if err := configure(); err != nil {
			_ = conn.Close()
			return nil, netip.Addr{}, fmt.Errorf("configure raw ICMPv6 NDP socket: %w", err)
		}
	}
	client := &darwinNDPConn{conn: conn, packet: packet, iface: iface, source: localIP}
	return &nativeNDPProber{client: client, iface: iface}, localIP, nil
}

func darwinNDPListenAddress(localIP netip.Addr, iface *net.Interface) string {
	if localIP.IsLinkLocalUnicast() && localIP.Zone() == "" {
		localIP = localIP.WithZone(iface.Name)
	}
	return localIP.String()
}

func (c *darwinNDPConn) SetReadDeadline(deadline time.Time) error {
	return c.packet.SetReadDeadline(deadline)
}

func (c *darwinNDPConn) WriteTo(message ndp.Message, controlMessage *ipv6.ControlMessage, destination netip.Addr) error {
	data, err := ndp.MarshalMessage(message)
	if err != nil {
		return err
	}
	control := ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: c.iface.Index, Src: c.source.AsSlice()}
	if controlMessage != nil {
		control.HopLimit = controlMessage.HopLimit
		control.IfIndex = controlMessage.IfIndex
		if len(controlMessage.Src) > 0 {
			control.Src = controlMessage.Src
		}
	}
	_, err = c.packet.WriteTo(data, &control, &net.IPAddr{IP: destination.AsSlice(), Zone: c.iface.Name})
	return err
}

func (c *darwinNDPConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	buffer := make([]byte, 65535)
	for {
		n, controlMessage, source, err := c.packet.ReadFrom(buffer)
		if err != nil {
			return nil, nil, netip.Addr{}, err
		}
		ip, ok := source.(*net.IPAddr)
		if !ok {
			return nil, nil, netip.Addr{}, fmt.Errorf("unexpected ICMPv6 source address type %T", source)
		}
		sourceIP, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			return nil, nil, netip.Addr{}, fmt.Errorf("invalid ICMPv6 source address %v", ip.IP)
		}
		sourceIP = sourceIP.WithZone(c.iface.Name)
		if sourceIP.WithZone("") == c.source.WithZone("") {
			continue
		}
		message, err := ndp.ParseMessage(buffer[:n])
		if err != nil {
			continue
		}
		return message, controlMessage, sourceIP, nil
	}
}

func (c *darwinNDPConn) Close() error {
	return c.conn.Close()
}
