// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

type linuxARPProber struct {
	iface   *net.Interface
	localIP netip.Addr
}

func newARPProber(iface *net.Interface, localIP netip.Addr) (arpProber, error) {
	return &linuxARPProber{iface: iface, localIP: localIP}, nil
}

func (p *linuxARPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (hardware net.HardwareAddr, rtt time.Duration, err error) {
	started := time.Now()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	connection, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IP(p.localIP.AsSlice())}, &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: 9,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("open unprivileged IPv4 neighbor probe: %w", err)
	}
	defer func() {
		if closeErr := connection.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close IPv4 neighbor probe: %w", closeErr))
		}
	}()

	if _, err := writeWithContext(ctx, connection, []byte{0}, timeout); err != nil {
		return nil, time.Since(started), fmt.Errorf("send kernel-managed ARP probe: %w", err)
	}

	deadline := started.Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, time.Since(started), err
		}
		hardware, err := linuxARPNeighborAddress(ctx, p.iface.Index, target)
		if err != nil {
			return nil, time.Since(started), fmt.Errorf("read IPv4 neighbor table: %w", err)
		}
		if len(hardware) > 0 {
			return hardware, time.Since(started), nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, time.Since(started), os.ErrDeadlineExceeded
		}
		wait := 20 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, time.Since(started), ctx.Err()
		case <-timer.C:
		}
	}
}

func (*linuxARPProber) Close() error {
	return nil
}

func (*linuxARPProber) MessageSize() (int, bool) {
	return 0, false
}
