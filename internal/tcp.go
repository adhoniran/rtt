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
	"fmt"
	"io"
	"net"
	"strconv"
	"syscall"
	"time"
)

func RunTCP(ctx context.Context, cfg *AppConfig, reporter ProbeReporter) error {
	network := transportNetwork("tcp", cfg)

	var localAddr *net.TCPAddr
	if cfg.Interface != "" {
		iface, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			return fmt.Errorf("select TCP interface: %w", err)
		}
		ip, err := interfaceLocalIP(iface, cfg.Target, cfg.IPv4, cfg.IPv6)
		if err != nil {
			return fmt.Errorf("select TCP source address: %w", err)
		}
		localAddr = &net.TCPAddr{IP: ip}
	}

	dialer := &net.Dialer{
		Timeout:   time.Duration(cfg.Timeout) * time.Millisecond,
		LocalAddr: localAddr,
	}

	dialer.Control = func(network, address string, c syscall.RawConn) error {
		var optionErr error
		if err := c.Control(func(fd uintptr) {
			optionErr = Platform.SetSocketOptions(fd, cfg)
		}); err != nil {
			return fmt.Errorf("control TCP socket: %w", err)
		}
		return optionErr
	}
	return runTCPWithDialer(ctx, cfg, reporter, network, dialer)
}

type tcpContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func runTCPWithDialer(ctx context.Context, cfg *AppConfig, reporter ProbeReporter, network string, dialer tcpContextDialer) error {
	portStr := strconv.Itoa(cfg.Port)
	address := net.JoinHostPort(cfg.Target, portStr)
	payload := GetPayload("tcp", cfg.Port, cfg.Payload)
	stats := newProbeStats(cfg.Jitter)
	attempt := 1

	reportProbe(reporter, ProbeEvent{Kind: ProbeStarted, Protocol: "TCP", Target: cfg.Target, Port: cfg.Port})
	finish := func() {
		reportProbe(reporter, ProbeEvent{
			Kind:     ProbeFinished,
			Protocol: "TCP",
			Summary:  stats.summary(net.JoinHostPort(cfg.Target, portStr), "TCP"),
		})
	}

	delay := time.Duration(cfg.Delay) * time.Second
	if delay == 0 {
		delay = 500 * time.Millisecond // minimum safe delay
	}
	ticker := time.NewTicker(delay)
	defer ticker.Stop()

	for (cfg.Count == 0 || attempt <= cfg.Count) && (cfg.StopAfter == 0 || stats.received < cfg.StopAfter) {
		stats.recordAttempt()
		event, conn := runTCPProbe(ctx, dialer, network, address, attempt, payload, time.Duration(cfg.Timeout)*time.Millisecond)
		if event.Success {
			stats.recordSuccess(event.RTT)
			if cfg.Beep {
				SM.Play(Success)
			}
		} else if cfg.Beep {
			SM.Play(Failure)
		}
		reportProbe(reporter, event)
		if conn != nil {
			if err := conn.Close(); err != nil {
				reportProbe(reporter, ProbeEvent{Kind: ProbeDiagnostic, Err: fmt.Errorf("TCP connection close error: %w", err)})
			}
		}

		if (cfg.Count > 0 && attempt >= cfg.Count) || (cfg.StopAfter > 0 && stats.received >= cfg.StopAfter) {
			attempt++
			break
		}

		attempt++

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

func runTCPProbe(ctx context.Context, dialer tcpContextDialer, network, address string, sequence int, payload []byte, timeout time.Duration) (ProbeEvent, net.Conn) {
	return runTCPProbeWithClock(ctx, dialer, network, address, sequence, payload, timeout, time.Now)
}

func runTCPProbeWithClock(ctx context.Context, dialer tcpContextDialer, network, address string, sequence int, payload []byte, timeout time.Duration, now func() time.Time) (ProbeEvent, net.Conn) {
	start := now()
	conn, err := dialer.DialContext(ctx, network, address)
	duration := now().Sub(start)
	if err != nil {
		return ProbeEvent{
			Kind: ProbeResult, Protocol: "TCP", Target: formatProbeTargetFromError(address, err),
			Sequence: sequence, Outcome: "connection failed", Err: err, SizeKind: "TCP payload",
		}, nil
	}

	target := formatProbeTargetFromAddr(address, conn.RemoteAddr())
	sentBytes := 0
	outcome := "connected"
	var writeErr error
	if payload != nil {
		sentBytes, writeErr = writeWithContext(ctx, conn, payload, timeout)
		if writeErr == nil && sentBytes != len(payload) {
			writeErr = io.ErrShortWrite
		}
		if writeErr != nil {
			outcome = "payload send error"
		}
	}

	return ProbeEvent{
		Kind: ProbeResult, Protocol: "TCP", Target: target, Sequence: sequence,
		Outcome: outcome, Err: writeErr, RTT: duration, SizeBytes: sentBytes,
		SizeKind: "TCP payload", SizeKnown: true, Success: writeErr == nil,
	}, conn
}
