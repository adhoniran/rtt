// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux && !windows

package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/mdlayher/arp"
)

type rawARPProber struct {
	client *arp.Client
}

func newARPProber(iface *net.Interface, _ netip.Addr) (arpProber, error) {
	client, err := arp.Dial(iface)
	if err != nil {
		return nil, fmt.Errorf("open raw ARP layer-2 socket: %w; no unprivileged ARP backend is available; %s", err, Platform.PrivilegeHint())
	}
	return &rawARPProber{client: client}, nil
}

func (p *rawARPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (net.HardwareAddr, time.Duration, error) {
	started := time.Now()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if err := sendARPRequest(p.client, target, timeout); err != nil {
		return nil, time.Since(started), fmt.Errorf("send ARP request: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, time.Since(started), os.ErrDeadlineExceeded
		}
		var packet *arp.Packet
		err := readWithContextFunc(ctx, remaining, p.client.SetDeadline, func() error {
			var readErr error
			packet, _, readErr = p.client.Read()
			return readErr
		})
		if err != nil {
			return nil, time.Since(started), err
		}
		if packet.Operation == arp.OperationReply && packet.SenderIP == target {
			return append(net.HardwareAddr(nil), packet.SenderHardwareAddr...), time.Since(started), nil
		}
	}
}

func (p *rawARPProber) Close() error {
	return p.client.Close()
}

func (*rawARPProber) MessageSize() (int, bool) {
	return arpMessageSizeBytes, true
}
