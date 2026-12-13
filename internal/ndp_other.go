// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux && !windows

package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/mdlayher/ndp"
)

type nativeNDPProber struct {
	client *ndp.Conn
	iface  *net.Interface
}

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	client, sourceIP, err := ndp.Listen(iface, ndp.Addr(localIP.String()))
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("open raw ICMPv6 NDP socket: %w; the macOS backend has no unprivileged fallback", err)
	}
	return &nativeNDPProber{client: client, iface: iface}, sourceIP, nil
}

func ndpMessageSize(iface *net.Interface) (int, bool) {
	request := &ndp.NeighborSolicitation{TargetAddress: netip.IPv6Loopback()}
	if len(iface.HardwareAddr) > 0 {
		request.Options = []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      iface.HardwareAddr,
		}}
	}
	message, err := ndp.MarshalMessage(request)
	if err != nil {
		return 0, false
	}
	return len(message), true
}

func (p *nativeNDPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (ndpProbeResult, error) {
	hardware, rtt, err := sendNDPRequest(ctx, p.client, target, p.iface, timeout)
	return ndpProbeResult{Hardware: hardware, RTT: rtt}, err
}

func (p *nativeNDPProber) Close() error {
	return p.client.Close()
}
