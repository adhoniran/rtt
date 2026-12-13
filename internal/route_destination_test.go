// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestResolveRouteDestination(t *testing.T) {
	firstInterface := &net.Interface{Index: 7, Name: "test0"}
	secondInterface := &net.Interface{Index: 8, Name: "test1"}
	interfaces := map[string]*net.Interface{
		"test0": firstInterface,
		"test1": secondInterface,
		"7":     firstInterface,
	}
	resolve := func(name string) (*net.Interface, error) {
		iface, ok := interfaces[name]
		if !ok {
			return nil, errors.New("interface not found")
		}
		return iface, nil
	}

	tests := []struct {
		name          string
		destination   *net.IPAddr
		interfaceName string
		ipv6          bool
		wantIP        string
		wantZone      string
		wantInterface int
		wantErr       string
	}{
		{name: "explicit link-local zone", destination: &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "test0"}, ipv6: true, wantIP: "fe80::1", wantZone: "test0", wantInterface: 7},
		{name: "numeric link-local zone", destination: &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "7"}, ipv6: true, wantIP: "fe80::1", wantZone: "7", wantInterface: 7},
		{name: "interface supplies link-local zone", destination: &net.IPAddr{IP: net.ParseIP("fe80::1")}, interfaceName: "test0", ipv6: true, wantIP: "fe80::1", wantZone: "test0", wantInterface: 7},
		{name: "link-local target requires scope", destination: &net.IPAddr{IP: net.ParseIP("fe80::1")}, ipv6: true, wantErr: "requires a zone or --interface"},
		{name: "conflicting zone and interface", destination: &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "test0"}, interfaceName: "test1", ipv6: true, wantErr: "conflicts with requested interface"},
		{name: "global IPv6 without interface", destination: &net.IPAddr{IP: net.ParseIP("2001:db8::1")}, ipv6: true, wantIP: "2001:db8::1"},
		{name: "global IPv6 keeps requested interface", destination: &net.IPAddr{IP: net.ParseIP("2001:db8::1")}, interfaceName: "test1", ipv6: true, wantIP: "2001:db8::1", wantInterface: 8},
		{name: "zone rejected for global IPv6", destination: &net.IPAddr{IP: net.ParseIP("2001:db8::1"), Zone: "test0"}, ipv6: true, wantErr: "only valid for a link-local"},
		{name: "IPv4 destination", destination: &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, wantIP: "192.0.2.1"},
		{name: "family mismatch", destination: &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, ipv6: true, wantErr: "does not match the requested IPv6 family"},
		{name: "unresolvable zone", destination: &net.IPAddr{IP: net.ParseIP("fe80::1"), Zone: "missing"}, ipv6: true, wantErr: "resolve IPv6 zone"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := resolveRouteDestinationWithResolver(test.destination, test.interfaceName, test.ipv6, resolve)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("resolveRouteDestinationWithResolver() error = %v, want text %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveRouteDestinationWithResolver() error = %v", err)
			}
			if got.IP.String() != test.wantIP {
				t.Errorf("destination IP = %s, want %s", got.IP, test.wantIP)
			}
			if got.Zone != test.wantZone {
				t.Errorf("destination zone = %q, want %q", got.Zone, test.wantZone)
			}
			if got.Interface == nil {
				if test.wantInterface != 0 {
					t.Errorf("destination interface is nil, want index %d", test.wantInterface)
				}
			} else if got.Interface.Index != test.wantInterface {
				t.Errorf("destination interface index = %d, want %d", got.Interface.Index, test.wantInterface)
			}
		})
	}
}

func TestRouteInterfaceByNameOrIndexRejectsInvalidIndex(t *testing.T) {
	if _, err := routeInterfaceByNameOrIndex("0"); err == nil {
		t.Fatal("routeInterfaceByNameOrIndex(0) succeeded, want an error")
	}
}
