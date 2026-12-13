// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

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

const arpMessageSizeBytes = 28

func RunARP(ctx context.Context, cfg *AppConfig, reporter ProbeReporter) (runErr error) {
	// Resolve host to IP
	dstIP, err := resolveIPv4(cfg.Target)
	if err != nil {
		return fmt.Errorf("resolve ARP target: %w", err)
	}

	var iface *net.Interface
	var localIP netip.Addr

	if cfg.Interface != "" {
		i, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			return fmt.Errorf("find ARP interface %q: %w", cfg.Interface, err)
		}
		iface = i
		addrs, err := i.Addrs()
		if err != nil {
			return fmt.Errorf("read addresses for ARP interface %s: %w", i.Name, err)
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap().Is4() {
					ip = ip.Unmap()
					localIP = ip
					break
				}
			}
		}
		if !localIP.IsValid() {
			return fmt.Errorf("interface %s has no IPv4 address", i.Name)
		}
	} else {
		i, lIP, err := findInterfaceFor(dstIP)
		if err != nil {
			return fmt.Errorf("determine ARP interface: %w", err)
		}
		iface = i
		localIP = lIP
	}

	prober, err := newARPProber(iface, localIP)
	if err != nil {
		return fmt.Errorf("initialize ARP probe: %w", err)
	}
	defer func() {
		if err := prober.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close ARP probe: %w", err))
		}
	}()
	messageSizeBytes, sizeKnown := prober.MessageSize()
	sizeKind := ""
	if sizeKnown {
		sizeKind = "ARP message"
	}

	reportProbe(reporter, ProbeEvent{Kind: ProbeStarted, Protocol: "ARP", Target: cfg.Target, Address: dstIP.String(), SourceIP: localIP.String(), Interface: iface.Name})

	stats := newProbeStats(cfg.Jitter)

	delay := time.Duration(cfg.Delay) * time.Second
	if delay == 0 {
		delay = 1 * time.Second
	}
	ticker := time.NewTicker(delay)
	defer ticker.Stop()
	finish := func() {
		reportProbe(reporter, ProbeEvent{
			Kind:     ProbeFinished,
			Protocol: "ARP",
			Summary:  stats.summary(formatProbeTarget(cfg.Target, dstIP.String()), "ARP"),
		})
	}

	// Main loop
	// count=0 means infinite
	for {
		if cfg.Count > 0 && stats.attempted >= cfg.Count {
			break
		}

		stats.recordAttempt()
		sequence := stats.attempted
		mac, rtt, err := prober.Probe(ctx, dstIP, time.Duration(cfg.Timeout)*time.Millisecond)

		if err != nil {
			if ctx.Err() != nil {
				finish()
				return nil
			}
			outcome := "probe error"
			var probeErr error = err
			resultSizeBytes := 0
			resultSizeKind := ""
			resultSizeKnown := false
			if errors.Is(err, os.ErrDeadlineExceeded) {
				outcome = "timeout"
				probeErr = nil
				resultSizeBytes = messageSizeBytes
				resultSizeKind = sizeKind
				resultSizeKnown = sizeKnown
			}
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ARP", Target: formatProbeTarget(cfg.Target, dstIP.String()), Sequence: sequence, Outcome: outcome, Err: probeErr, SizeBytes: resultSizeBytes, SizeKind: resultSizeKind, SizeKnown: resultSizeKnown})
			if cfg.Beep {
				SM.Play(Failure)
			}
		} else {
			stats.recordSuccess(rtt)
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ARP", Target: formatProbeTarget(cfg.Target, dstIP.String()), Sequence: sequence, Outcome: "neighbor response", RTT: rtt, MAC: mac.String(), SizeBytes: messageSizeBytes, SizeKind: sizeKind, SizeKnown: sizeKnown, Success: true})
			if cfg.Beep {
				SM.Play(Success)
			}

			if cfg.StopAfter > 0 && stats.received >= cfg.StopAfter {
				finish()
				return nil
			}
		}

		// Wait for next tick or cancellation
		select {
		case <-ctx.Done():
			finish()
			return nil
		case <-ticker.C:
		}
	}

	finish()
	return nil
}

func resolveIPv4(host string) (netip.Addr, error) {
	// Try parsing as IP first
	addr, err := netip.ParseAddr(host)
	if err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return addr, nil
		}
		return netip.Addr{}, fmt.Errorf("no IPv4 address found for %s", host)
	}

	// Lookup
	ips, err := net.LookupIP(host)
	if err != nil {
		return netip.Addr{}, err
	}

	for _, ip := range ips {
		// Convert strings to netip
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addr = addr.Unmap()
			if addr.Is4() {
				return addr, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 address found for %s", host)
}

func findInterfaceFor(dst netip.Addr) (iface *net.Interface, localIP netip.Addr, resultErr error) {
	// DialUDP to find outgoing interface
	// netip.Addr needs String()
	conn, err := net.Dial("udp4", dst.String()+":1")
	if err != nil {
		return nil, netip.Addr{}, err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close interface discovery connection: %w", err))
		}
	}()

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, netip.Addr{}, fmt.Errorf("unexpected local address type %T", conn.LocalAddr())
	}
	routeIP, ok := netip.AddrFromSlice(localAddr.IP)
	if !ok {
		return nil, netip.Addr{}, fmt.Errorf("invalid local IP")
	}
	routeIP = routeIP.Unmap()

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, netip.Addr{}, err
	}

	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			// addr is IPNet
			if ipnet, ok := addr.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipnet.IP); ok && ip.Unmap() == routeIP {
					return &iface, routeIP, nil
				}
			}
		}
	}
	return nil, netip.Addr{}, fmt.Errorf("interface not found for local IP %s", routeIP)
}

type arpRequester interface {
	SetDeadline(time.Time) error
	Request(netip.Addr) error
}

type arpProber interface {
	Probe(context.Context, netip.Addr, time.Duration) (net.HardwareAddr, time.Duration, error)
	MessageSize() (int, bool)
	Close() error
}

func sendARPRequest(c arpRequester, dstIP netip.Addr, timeout time.Duration) error {
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	return c.Request(dstIP)
}
