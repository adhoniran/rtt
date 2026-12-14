// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

type nativeNDPProber struct {
	client *ndp.Conn
	iface  *net.Interface
}

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	client, sourceIP, err := ndp.Listen(iface, ndp.Addr(localIP.String()))
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("open raw ICMPv6 NDP socket: %w; %s", err, Platform.PrivilegeHint())
	}
	if err := client.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true); err != nil {
		_ = client.Close()
		return nil, netip.Addr{}, fmt.Errorf("enable NDP receive metadata: %w", err)
	}
	return &nativeNDPProber{client: client, iface: iface}, sourceIP, nil
}

func (p *nativeNDPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (ndpProbeResult, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if err := ctx.Err(); err != nil {
		return ndpProbeResult{}, err
	}
	initialEntry, initialFound := lookupNDPNeighborCache(p.iface.Index, target)
	hardware, rtt, err := sendNDPRequest(ctx, p.client, target, p.iface, timeout)
	if err == nil {
		return ndpProbeResult{Hardware: hardware, RTT: rtt}, nil
	}
	if !isNDPTimeout(err) || ctx.Err() != nil {
		return ndpProbeResult{}, err
	}
	currentEntry, currentFound := lookupNDPNeighborCache(p.iface.Index, target)
	return classifyNDPTimeout(initialEntry, initialFound, currentEntry, currentFound, err)
}

func (p *nativeNDPProber) Close() error {
	return p.client.Close()
}
