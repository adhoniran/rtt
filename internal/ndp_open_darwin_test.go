// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build darwin

package internal

import (
	"net"
	"net/netip"
	"testing"
)

func TestDarwinNDPListenAddressScopesLinkLocalAddress(t *testing.T) {
	iface := &net.Interface{Name: "en0"}
	for _, test := range []struct {
		name    string
		address netip.Addr
		want    string
	}{
		{name: "link-local", address: netip.MustParseAddr("fe80::1"), want: "fe80::1%en0"},
		{name: "already scoped", address: netip.MustParseAddr("fe80::1%en1"), want: "fe80::1%en1"},
		{name: "global", address: netip.MustParseAddr("2001:db8::1"), want: "2001:db8::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := darwinNDPListenAddress(test.address, iface); got != test.want {
				t.Fatalf("darwinNDPListenAddress() = %q, want %q", got, test.want)
			}
		})
	}
}
