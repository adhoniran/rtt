// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build darwin

package internal

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinRouteBindOption(t *testing.T) {
	for _, test := range []struct {
		name       string
		ipv6       bool
		wantLevel  int
		wantOption int
		wantValue  int
	}{
		{name: "IPv4", wantLevel: unix.IPPROTO_IP, wantOption: unix.IP_BOUND_IF, wantValue: 9},
		{name: "IPv6", ipv6: true, wantLevel: unix.IPPROTO_IPV6, wantOption: unix.IPV6_BOUND_IF, wantValue: 9},
	} {
		t.Run(test.name, func(t *testing.T) {
			level, option, value, err := darwinRouteBindOption(test.ipv6, 9)
			if err != nil {
				t.Fatalf("darwinRouteBindOption() error = %v", err)
			}
			if level != test.wantLevel || option != test.wantOption || value != test.wantValue {
				t.Fatalf("darwinRouteBindOption() = (%d, %d, %d), want (%d, %d, %d)", level, option, value, test.wantLevel, test.wantOption, test.wantValue)
			}
		})
	}
}

func TestDarwinRouteAddressPreservesZone(t *testing.T) {
	address := darwinRouteAddress(routeDestination{IP: net.ParseIP("fe80::1"), Zone: "en0"}, 0)
	if address.IP.String() != "fe80::1" || address.Zone != "en0" {
		t.Fatalf("route address = %+v, want fe80::1 scoped to en0", address)
	}
}

func TestDarwinRouteSocketInterface(t *testing.T) {
	iface := &net.Interface{Name: "lo0", Index: 1}
	for _, test := range []struct {
		name        string
		destination net.IP
		want        *net.Interface
	}{
		{name: "IPv4 loopback", destination: net.IPv4(127, 0, 0, 1)},
		{name: "IPv6 loopback", destination: net.IPv6loopback},
		{name: "non-loopback", destination: net.ParseIP("192.0.2.1"), want: iface},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := darwinRouteSocketInterface(routeDestination{IP: test.destination, Interface: iface})
			if got != test.want {
				t.Fatalf("darwinRouteSocketInterface() = %v, want %v", got, test.want)
			}
		})
	}
}
