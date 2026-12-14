// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxARPNeighborAddressUsesUnprivilegedRouteNetlink(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("find loopback interface: %v", err)
	}

	if _, err := linuxARPNeighborAddress(context.Background(), iface.Index, netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatalf("read IPv4 neighbor table without a raw packet socket: %v", err)
	}
}

func TestLinuxNDPMessageSizeIsKnown(t *testing.T) {
	if size, known := ndpMessageSize(&net.Interface{}); !known || size <= 0 {
		t.Fatalf("ndpMessageSize() = (%d, %t), want a known positive size", size, known)
	}
}

func TestParseLinuxNDPNeighborCacheEntry(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::10")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	for _, test := range []struct {
		name  string
		state uint16
		want  bool
	}{
		{name: "reachable", state: unix.NUD_REACHABLE, want: true},
		{name: "stale", state: unix.NUD_STALE, want: true},
		{name: "permanent", state: unix.NUD_PERMANENT, want: true},
		{name: "noarp", state: unix.NUD_NOARP, want: true},
		{name: "failed", state: unix.NUD_FAILED},
		{name: "incomplete", state: unix.NUD_INCOMPLETE},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := linuxNDPNeighborMessage(7, test.state, target, hardware)
			got, matched, err := parseLinuxNeighborEntryWithStates(message, 7, target, unix.AF_INET6, linuxCachedNeighborStates)
			if err != nil {
				t.Fatalf("parseLinuxNeighborEntryWithStates() error = %v", err)
			}
			if matched != test.want {
				t.Fatalf("cache entry matched = %t, want %t", matched, test.want)
			}
			if matched && (got.Hardware.String() != hardware.String() || got.State != uint32(test.state)) {
				t.Fatalf("cache entry = %+v, want hardware %s and state %d", got, hardware, test.state)
			}
		})
	}

	message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware)
	firstAttributeSize := (linuxNDPAttributeHeader + 16 + 3) &^ 3
	binary.NativeEndian.PutUint16(message.Data[linuxNDPNeighborSize+firstAttributeSize:], 1)
	if _, _, err := parseLinuxNeighborEntryWithStates(message, 7, target, unix.AF_INET6, linuxCachedNeighborStates); err == nil {
		t.Fatal("parseLinuxNeighborEntryWithStates() error = nil, want malformed attribute error")
	}
}

func TestParseLinuxARPNeighbor(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.10")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	data := make([]byte, linuxNDPNeighborSize)
	data[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(data[4:8], 7)
	binary.NativeEndian.PutUint16(data[8:10], unix.NUD_REACHABLE)
	address := target.As4()
	data = appendLinuxNDPAttribute(data, linuxNDADestination, address[:])
	data = appendLinuxNDPAttribute(data, linuxNDALinkLayerAddress, hardware)
	message := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH}, Data: data}

	got, matched, err := parseLinuxNeighbor(message, 7, target, unix.AF_INET)
	if err != nil {
		t.Fatalf("parseLinuxNeighbor(): %v", err)
	}
	if !matched || got.String() != hardware.String() {
		t.Fatalf("neighbor = %s, matched=%t; want %s, true", got, matched, hardware)
	}
}

func linuxNDPNeighborMessage(interfaceIndex int, state uint16, target netip.Addr, hardware net.HardwareAddr) syscall.NetlinkMessage {
	address := target.As16()
	data := make([]byte, linuxNDPNeighborSize)
	data[0] = unix.AF_INET6
	binary.NativeEndian.PutUint32(data[4:8], uint32(interfaceIndex))
	binary.NativeEndian.PutUint16(data[8:10], state)
	data = appendLinuxNDPAttribute(data, linuxNDADestination, address[:])
	data = appendLinuxNDPAttribute(data, linuxNDALinkLayerAddress, hardware)
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH},
		Data:   data,
	}
}

func appendLinuxNDPAttribute(data []byte, attributeType uint16, value []byte) []byte {
	length := linuxNDPAttributeHeader + len(value)
	attribute := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(attribute[:2], uint16(length))
	binary.NativeEndian.PutUint16(attribute[2:4], attributeType)
	copy(attribute[linuxNDPAttributeHeader:], value)
	return append(data, attribute...)
}
