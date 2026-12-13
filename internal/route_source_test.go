// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"net"
	"testing"
)

func TestSelectRouteSourceAddress(t *testing.T) {
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.0.2.10").To4(), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("169.254.10.2").To4(), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.ParseIP("127.0.0.1").To4(), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("fe80::10"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
	}

	for _, test := range []struct {
		destination string
		want        string
	}{
		{destination: "198.51.100.1", want: "192.0.2.10"},
		{destination: "169.254.10.9", want: "169.254.10.2"},
		{destination: "127.0.0.2", want: "127.0.0.1"},
		{destination: "2001:db8::20", want: "2001:db8::10"},
		{destination: "fe80::20", want: "fe80::10"},
		{destination: "ff02::1", want: "fe80::10"},
		{destination: "::1", want: "::1"},
	} {
		t.Run(test.destination, func(t *testing.T) {
			got, err := selectRouteSourceAddress(addresses, net.ParseIP(test.destination))
			if err != nil {
				t.Fatalf("selectRouteSourceAddress() error = %v", err)
			}
			if got.String() != test.want {
				t.Fatalf("source address = %s, want %s", got, test.want)
			}
		})
	}
}

func TestSelectRouteSourceAddressRejectsMissingFamily(t *testing.T) {
	addresses := []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10").To4(), Mask: net.CIDRMask(24, 32)}}
	if _, err := selectRouteSourceAddress(addresses, net.ParseIP("2001:db8::1")); err == nil {
		t.Fatal("selectRouteSourceAddress() succeeded without a matching address family")
	}
}
