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
	"net"
	"strconv"
	"syscall"
	"time"
)

func RunUDP(ctx context.Context, cfg *AppConfig, reporter ProbeReporter) error {
	portStr := strconv.Itoa(cfg.Port)
	address := net.JoinHostPort(cfg.Target, portStr)
	network := transportNetwork("udp", cfg)

	var localAddr *net.UDPAddr
	if cfg.Interface != "" {
		iface, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			return fmt.Errorf("select UDP interface: %w", err)
		}
		ip, err := interfaceLocalIP(iface, cfg.Target, cfg.IPv4, cfg.IPv6)
		if err != nil {
			return fmt.Errorf("select UDP source address: %w", err)
		}
		localAddr = &net.UDPAddr{IP: ip}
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
			return fmt.Errorf("control UDP socket: %w", err)
		}
		return optionErr
	}

	stats := newProbeStats(cfg.Jitter)
	attempt := 1

	reportProbe(reporter, ProbeEvent{Kind: ProbeStarted, Protocol: "UDP", Target: cfg.Target, Port: cfg.Port})
	finish := func() {
		reportProbe(reporter, ProbeEvent{
			Kind:     ProbeFinished,
			Protocol: "UDP",
			Summary:  stats.summary(net.JoinHostPort(cfg.Target, portStr), "UDP"),
		})
	}

	delay := time.Duration(cfg.Delay) * time.Second
	if delay == 0 {
		delay = 500 * time.Millisecond
	}
	ticker := time.NewTicker(delay)
	defer ticker.Stop()

	for (cfg.Count == 0 || attempt <= cfg.Count) && (cfg.StopAfter == 0 || stats.received < cfg.StopAfter) {
		stats.recordAttempt()
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "UDP", Target: formatProbeTargetFromError(address, err), Sequence: attempt, Outcome: "dial failed", Err: err, SizeKind: "UDP payload"})
			if cfg.Beep {
				SM.Play(Failure)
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
			continue
		}

		var message []byte
		payload := GetPayload("udp", cfg.Port, cfg.Payload)
		if payload != nil {
			message = payload
		} else if cfg.Size > 0 {
			message = make([]byte, cfg.Size)
		} else {
			message = []byte("ping")
		}

		start := time.Now()
		sentBytes, err := conn.Write(message)
		if err != nil {
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "UDP", Target: formatProbeTargetFromAddr(address, conn.RemoteAddr()), Sequence: attempt, Outcome: "send error", Err: err, SizeBytes: sentBytes, SizeKind: "UDP payload", SizeKnown: true})
			if cfg.Beep {
				SM.Play(Failure)
			}
			if closeErr := conn.Close(); closeErr != nil {
				reportProbe(reporter, ProbeEvent{Kind: ProbeDiagnostic, Err: fmt.Errorf("UDP connection close error: %w", closeErr)})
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
			continue
		}

		buffer := make([]byte, 1024)
		_, err = readWithContext(ctx, conn, buffer, time.Duration(cfg.Timeout)*time.Millisecond)
		duration := time.Since(start)

		if err != nil {
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "UDP", Target: formatProbeTargetFromAddr(address, conn.RemoteAddr()), Sequence: attempt, Outcome: "no response", Err: err, SizeBytes: sentBytes, SizeKind: "UDP payload", SizeKnown: true})
			if cfg.Beep {
				SM.Play(Failure)
			}
		} else {
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "UDP", Target: formatProbeTargetFromAddr(address, conn.RemoteAddr()), Sequence: attempt, Outcome: "response", RTT: duration, SizeBytes: sentBytes, SizeKind: "UDP payload", SizeKnown: true, Success: true})
			if cfg.Beep {
				SM.Play(Success)
			}
			stats.recordSuccess(duration)
		}

		if closeErr := conn.Close(); closeErr != nil {
			reportProbe(reporter, ProbeEvent{Kind: ProbeDiagnostic, Err: fmt.Errorf("UDP connection close error: %w", closeErr)})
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
