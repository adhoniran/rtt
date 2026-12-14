// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !darwin

package internal

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/mdlayher/ndp"
)

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	client, sourceIP, err := ndp.Listen(iface, ndp.Addr(localIP.String()))
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("open raw ICMPv6 NDP socket: %w; %s", err, Platform.PrivilegeHint())
	}
	if err := configureNDPReceiveMetadata(client); err != nil {
		_ = client.Close()
		return nil, netip.Addr{}, fmt.Errorf("enable NDP receive metadata: %w", err)
	}
	return &nativeNDPProber{client: client, iface: iface}, sourceIP, nil
}
