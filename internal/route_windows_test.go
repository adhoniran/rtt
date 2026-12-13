// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRouteIPv6AddressesPreserveScope(t *testing.T) {
	iface := &net.Interface{Index: 17, Name: "test0"}
	source, destination, err := windowsRouteIPv6Addresses(routeDestination{
		IP:        net.ParseIP("fe80::1"),
		Zone:      "test0",
		Interface: iface,
	}, net.ParseIP("fe80::2"))
	if err != nil {
		t.Fatalf("windowsRouteIPv6Addresses() error = %v", err)
	}
	if source.Family != windows.AF_INET6 || destination.Family != windows.AF_INET6 {
		t.Fatalf("address families = %d/%d, want IPv6", source.Family, destination.Family)
	}
	if source.ScopeID != 17 || destination.ScopeID != 17 {
		t.Fatalf("scope IDs = %d/%d, want interface index 17", source.ScopeID, destination.ScopeID)
	}
	if !net.IP(source.Address[:]).Equal(net.ParseIP("fe80::2")) || !net.IP(destination.Address[:]).Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("source/destination addresses = %s/%s", net.IP(source.Address[:]), net.IP(destination.Address[:]))
	}
}

func TestWindowsRouteIPv4AddressUsesNetworkBytes(t *testing.T) {
	got, err := windowsRouteIPv4Address(net.ParseIP("192.0.2.1"))
	if err != nil {
		t.Fatalf("windowsRouteIPv4Address() error = %v", err)
	}
	var address [4]byte
	binary.LittleEndian.PutUint32(address[:], got)
	if net.IP(address[:]).String() != "192.0.2.1" {
		t.Fatalf("encoded IPv4 address = %s, want 192.0.2.1", net.IP(address[:]))
	}
}
