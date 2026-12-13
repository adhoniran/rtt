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

type windowsARPProber struct {
	iface   *net.Interface
	localIP netip.Addr
}

func newARPProber(iface *net.Interface, localIP netip.Addr) (arpProber, error) {
	return &windowsARPProber{iface: iface, localIP: localIP}, nil
}

func (p *windowsARPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (net.HardwareAddr, time.Duration, error) {
	return windowsProbeNeighbor(ctx, p.iface, p.localIP, target, timeout)
}

func (*windowsARPProber) Close() error {
	return nil
}

func (*windowsARPProber) MessageSize() (int, bool) {
	return 0, false
}
