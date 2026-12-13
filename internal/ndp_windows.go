// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"context"
	"net"
	"net/netip"
	"time"
)

type windowsNDPProber struct {
	iface   *net.Interface
	localIP netip.Addr
}

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	return &windowsNDPProber{iface: iface, localIP: localIP}, localIP, nil
}

func ndpMessageSize(*net.Interface) (int, bool) {
	return 0, false
}

func (p *windowsNDPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (ndpProbeResult, error) {
	return windowsProbeNDPNeighbor(ctx, p.iface, p.localIP, target, timeout)
}

func (*windowsNDPProber) Close() error {
	return nil
}
