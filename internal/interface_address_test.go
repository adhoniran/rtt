// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"net"
	"testing"
)

func TestSelectInterfaceIPMatchesTargetFamily(t *testing.T) {
	ipv4Address := &net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}
	ipv6Address := &net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)}
	addresses := []net.Addr{ipv4Address, ipv6Address}

	for _, test := range []struct {
		name    string
		target  net.IP
		ipv4    bool
		ipv6    bool
		want    string
		wantErr bool
	}{
		{name: "IPv4 destination", target: net.ParseIP("198.51.100.1"), want: "192.0.2.10"},
		{name: "IPv6 destination", target: net.ParseIP("2001:db8::20"), want: "2001:db8::10"},
		{name: "requested IPv4 rejects IPv6", target: net.ParseIP("2001:db8::20"), ipv4: true, wantErr: true},
		{name: "requested IPv6 rejects IPv4", target: net.ParseIP("198.51.100.1"), ipv6: true, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := selectInterfaceIP(addresses, []net.IP{test.target}, test.ipv4, test.ipv6)
			if (err != nil) != test.wantErr {
				t.Fatalf("selectInterfaceIP() error = %v, wantErr %t", err, test.wantErr)
			}
			if !test.wantErr && got.String() != test.want {
				t.Fatalf("selectInterfaceIP() = %s, want %s", got, test.want)
			}
		})
	}
}
