// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"net"
	"net/netip"
	"time"
)

type nativeNDPProber struct {
	client ndpClient
	iface  *net.Interface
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
