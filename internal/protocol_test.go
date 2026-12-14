// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type probeEventRecorder struct {
	mu     sync.Mutex
	events []ProbeEvent
}

type tcpDialerFunc func(context.Context, string, string) (net.Conn, error)

func (dial tcpDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

type tcpWriteResultConn struct {
	net.Conn
	written int
	err     error
}

func (conn tcpWriteResultConn) Write([]byte) (int, error) {
	return conn.written, conn.err
}

func (r *probeEventRecorder) ReportProbe(event ProbeEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *probeEventRecorder) snapshot() []ProbeEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ProbeEvent(nil), r.events...)
}

func findProbeEvent(events []ProbeEvent, kind ProbeEventKind) (ProbeEvent, bool) {
	for _, event := range events {
		if event.Kind == kind {
			return event, true
		}
	}
	return ProbeEvent{}, false
}

func TestNewICMPPingerUsesRequestedFamilyForHostname(t *testing.T) {
	tests := []struct {
		name     string
		ipv4     bool
		ipv6     bool
		wantIPv4 bool
	}{
		{name: "IPv4", ipv4: true, wantIPv4: true},
		{name: "IPv6", ipv6: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pinger, err := newICMPPinger(&AppConfig{
				Target: "localhost",
				IPv4:   test.ipv4,
				IPv6:   test.ipv6,
			})
			if err != nil {
				if test.ipv6 {
					t.Skipf("localhost has no IPv6 address: %v", err)
				}
				t.Fatalf("create pinger: %v", err)
			}

			gotIPv4 := pinger.IPAddr().IP.To4() != nil
			if gotIPv4 != test.wantIPv4 {
				t.Fatalf("resolved localhost address = %s, want IPv4=%t", pinger.IPAddr(), test.wantIPv4)
			}
		})
	}
}

func TestNewICMPPingerRejectsAddressFromWrongFamily(t *testing.T) {
	_, err := newICMPPinger(&AppConfig{Target: "127.0.0.1", IPv6: true})
	if err == nil {
		t.Fatal("expected IPv6 resolution to reject an IPv4 literal")
	}
}

func TestProbeNetworkSelectionHonorsAddressFamily(t *testing.T) {
	tests := []struct {
		name     string
		config   AppConfig
		wantTCP  string
		wantUDP  string
		wantICMP string
	}{
		{name: "default", wantTCP: "tcp", wantUDP: "udp"},
		{name: "IPv4", config: AppConfig{IPv4: true}, wantTCP: "tcp4", wantUDP: "udp4", wantICMP: "ip4"},
		{name: "IPv6", config: AppConfig{IPv6: true}, wantTCP: "tcp6", wantUDP: "udp6", wantICMP: "ip6"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := transportNetwork("tcp", &test.config); got != test.wantTCP {
				t.Errorf("TCP network = %q, want %q", got, test.wantTCP)
			}
			if got := transportNetwork("udp", &test.config); got != test.wantUDP {
				t.Errorf("UDP network = %q, want %q", got, test.wantUDP)
			}
			if got := icmpNetwork(&test.config); got != test.wantICMP {
				t.Errorf("ICMP network = %q, want %q", got, test.wantICMP)
			}
		})
	}
}

func TestProbeRunnersReturnSetupErrors(t *testing.T) {
	missingInterface := "rtt-test-interface-that-does-not-exist"
	if _, err := net.InterfaceByName(missingInterface); err == nil {
		t.Skipf("test interface %q unexpectedly exists", missingInterface)
	}

	t.Run("TCP interface", func(t *testing.T) {
		err := RunTCP(context.Background(), &AppConfig{Target: "127.0.0.1", Port: 80, Interface: missingInterface}, nil)
		if err == nil {
			t.Fatal("RunTCP() returned nil for a missing interface")
		}
	})

	t.Run("ARP target", func(t *testing.T) {
		err := RunARP(context.Background(), &AppConfig{Target: "::1"}, nil)
		if err == nil {
			t.Fatal("RunARP() returned nil for an IPv6-only target")
		}
	})

	t.Run("NDP target", func(t *testing.T) {
		err := RunNDP(context.Background(), &AppConfig{Target: "::1"}, nil)
		if err == nil {
			t.Fatal("RunNDP() returned nil for a loopback target")
		}
	})

	t.Run("ICMP address family", func(t *testing.T) {
		err := RunICMP(context.Background(), &AppConfig{Target: "127.0.0.1", IPv6: true}, nil)
		if err == nil {
			t.Fatal("RunICMP() returned nil when IPv6 was requested for an IPv4 target")
		}
	})
}

func TestTCPProbeSendsCustomPayloadAndSummarizesSuccess(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close TCP listener: %v", err)
		}
	})

	type serverResult struct {
		payload []byte
		err     error
	}
	serverResults := make(chan serverResult, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResults <- serverResult{err: err}
			return
		}
		payload, err := io.ReadAll(conn)
		if closeErr := conn.Close(); err == nil {
			err = closeErr
		}
		serverResults <- serverResult{payload: payload, err: err}
	}()

	cfg := &AppConfig{
		Target:  "127.0.0.1",
		Port:    listener.Addr().(*net.TCPAddr).Port,
		Count:   1,
		IPv4:    true,
		Timeout: 1000,
		Payload: "tcp probe payload",
		Jitter:  true,
	}
	reporter := &probeEventRecorder{}
	if err := RunTCP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run TCP probe: %v", err)
	}

	select {
	case result := <-serverResults:
		if result.err != nil {
			t.Fatalf("read TCP probe payload: %v", result.err)
		}
		if got := string(result.payload); got != cfg.Payload {
			t.Fatalf("TCP payload = %q, want %q", got, cfg.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCP probe")
	}
	events := reporter.snapshot()
	result, ok := findProbeEvent(events, ProbeResult)
	if !ok || result.Outcome != "connected" || !result.Success || result.Sequence != 1 || result.SizeBytes != len(cfg.Payload) || result.SizeKind != "TCP payload" || !result.SizeKnown {
		t.Fatalf("TCP result event = %+v, want successful connected probe", result)
	}
	finished, ok := findProbeEvent(events, ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 1 || !finished.Summary.HasRTT || finished.Summary.HasJitter {
		t.Fatalf("TCP completion event = %+v, want 1/1 RTT summary without a jitter pair", finished)
	}
}

func TestTCPProbeMeasuresDialDurationDeterministically(t *testing.T) {
	client, peer := net.Pipe()
	t.Cleanup(func() {
		if err := peer.Close(); err != nil {
			t.Errorf("close test peer: %v", err)
		}
	})
	dialer := tcpDialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	})
	started := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	nowCalls := 0
	now := func() time.Time {
		nowCalls++
		return started.Add(time.Duration(nowCalls-1) * 5 * time.Millisecond)
	}

	result, conn := runTCPProbeWithClock(context.Background(), dialer, "tcp4", "127.0.0.1:443", 1, nil, time.Second, now)
	if conn != client {
		t.Fatalf("runTCPProbeWithClock() connection = %v, want test connection", conn)
	}
	if err := conn.Close(); err != nil {
		t.Errorf("close test connection: %v", err)
	}
	if result.Outcome != "connected" || !result.Success || result.RTT != 5*time.Millisecond {
		t.Fatalf("TCP result = %+v, want successful probe with 5ms dial duration", result)
	}
}

func TestTCPProbeWriteFailureDoesNotCountAsSuccess(t *testing.T) {
	for _, test := range []struct {
		name    string
		written int
		err     error
	}{
		{name: "write error", written: 3, err: errors.New("write failed")},
		{name: "short write", written: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() {
				if err := server.Close(); err != nil {
					t.Errorf("close test server connection: %v", err)
				}
			})

			dialer := tcpDialerFunc(func(context.Context, string, string) (net.Conn, error) {
				return tcpWriteResultConn{Conn: client, written: test.written, err: test.err}, nil
			})
			cfg := &AppConfig{Target: "127.0.0.1", Port: 443, Count: 1, Timeout: 500, Payload: "payload"}
			reporter := &probeEventRecorder{}
			if err := runTCPWithDialer(context.Background(), cfg, reporter, "tcp4", dialer); err != nil {
				t.Fatalf("run TCP probe: %v", err)
			}

			events := reporter.snapshot()
			result, ok := findProbeEvent(events, ProbeResult)
			if !ok || result.Outcome != "payload send error" || result.Err == nil || result.Success || result.SizeBytes != test.written || !result.SizeKnown {
				t.Fatalf("TCP result event = %+v, want failed payload write with known bytes", result)
			}
			finished, ok := findProbeEvent(events, ProbeFinished)
			if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 0 {
				t.Fatalf("TCP completion event = %+v, want 1/0 summary", finished.Summary)
			}
		})
	}
}

func TestTCPProbeUsesIPv6WhenRequested(t *testing.T) {
	listener, err := net.Listen("tcp6", net.JoinHostPort("::1", "0"))
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close IPv6 TCP listener: %v", err)
		}
	})

	accepted := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			accepted <- err
			return
		}
		accepted <- conn.Close()
	}()

	cfg := &AppConfig{Target: "::1", Port: listener.Addr().(*net.TCPAddr).Port, Count: 1, IPv6: true, Timeout: 500}
	reporter := &probeEventRecorder{}
	if err := RunTCP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run IPv6 TCP probe: %v", err)
	}
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("accept IPv6 TCP probe: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for IPv6 TCP probe")
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "connected" || !result.Success || result.RTT < 0 || result.SizeBytes != 0 || result.SizeKind != "TCP payload" || !result.SizeKnown {
		t.Fatalf("IPv6 TCP result event = %+v, want successful connected probe", result)
	}
	finished, ok := findProbeEvent(reporter.snapshot(), ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 1 || !finished.Summary.HasRTT {
		t.Fatalf("IPv6 TCP completion event = %+v, want 1/1 RTT summary", finished.Summary)
	}
}

func TestUDPProbeSendsCustomPayloadAndSummarizesResponse(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close UDP listener: %v", err)
		}
	})

	type serverResult struct {
		payload []byte
		err     error
	}
	serverResults := make(chan serverResult, 1)
	go func() {
		buffer := make([]byte, 1024)
		n, addr, err := listener.ReadFromUDP(buffer)
		if err != nil {
			serverResults <- serverResult{err: err}
			return
		}
		payload := append([]byte(nil), buffer[:n]...)
		_, err = listener.WriteToUDP(payload, addr)
		serverResults <- serverResult{payload: payload, err: err}
	}()

	cfg := &AppConfig{
		Target:    "127.0.0.1",
		Port:      listener.LocalAddr().(*net.UDPAddr).Port,
		Count:     0,
		IPv4:      true,
		StopAfter: 1,
		Timeout:   1000,
		Payload:   "udp probe payload",
		Jitter:    true,
	}
	reporter := &probeEventRecorder{}
	if err := RunUDP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run UDP probe: %v", err)
	}

	select {
	case result := <-serverResults:
		if result.err != nil {
			t.Fatalf("echo UDP probe: %v", result.err)
		}
		if got := string(result.payload); got != cfg.Payload {
			t.Fatalf("UDP payload = %q, want %q", got, cfg.Payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for UDP probe")
	}
	events := reporter.snapshot()
	result, ok := findProbeEvent(events, ProbeResult)
	if !ok || result.Outcome != "response" || !result.Success || result.Sequence != 1 || result.RTT < 0 || result.SizeBytes != len(cfg.Payload) || result.SizeKind != "UDP payload" || !result.SizeKnown {
		t.Fatalf("UDP result event = %+v, want successful response", result)
	}
	finished, ok := findProbeEvent(events, ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 1 || !finished.Summary.HasRTT || finished.Summary.HasJitter {
		t.Fatalf("UDP completion event = %+v, want 1/1 RTT summary without a jitter pair", finished)
	}
}

func TestUDPProbeUsesIPv6WhenRequested(t *testing.T) {
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close IPv6 UDP listener: %v", err)
		}
	})

	type serverResult struct {
		payload []byte
		err     error
	}
	serverResults := make(chan serverResult, 1)
	go func() {
		buffer := make([]byte, 1024)
		n, addr, err := listener.ReadFromUDP(buffer)
		if err != nil {
			serverResults <- serverResult{err: err}
			return
		}
		payload := append([]byte(nil), buffer[:n]...)
		_, err = listener.WriteToUDP(payload, addr)
		serverResults <- serverResult{payload: payload, err: err}
	}()

	cfg := &AppConfig{
		Target:  "::1",
		Port:    listener.LocalAddr().(*net.UDPAddr).Port,
		Count:   1,
		IPv6:    true,
		Timeout: 500,
		Payload: "IPv6 UDP probe",
	}
	reporter := &probeEventRecorder{}
	if err := RunUDP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run IPv6 UDP probe: %v", err)
	}
	select {
	case result := <-serverResults:
		if result.err != nil {
			t.Fatalf("echo IPv6 UDP probe: %v", result.err)
		}
		if got := string(result.payload); got != cfg.Payload {
			t.Fatalf("IPv6 UDP payload = %q, want %q", got, cfg.Payload)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for IPv6 UDP probe")
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "response" || !result.Success || result.RTT < 0 || result.SizeBytes != len(cfg.Payload) || result.SizeKind != "UDP payload" || !result.SizeKnown {
		t.Fatalf("IPv6 UDP result event = %+v, want successful response", result)
	}
	finished, ok := findProbeEvent(reporter.snapshot(), ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 1 || !finished.Summary.HasRTT {
		t.Fatalf("IPv6 UDP completion event = %+v, want 1/1 RTT summary", finished.Summary)
	}
}

func TestTCPProbeReportsConnectionFailure(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close loopback listener: %v", err)
	}

	cfg := &AppConfig{Target: "127.0.0.1", Port: port, Count: 1, Timeout: 500}
	reporter := &probeEventRecorder{}
	if err := RunTCP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run failed TCP probe: %v", err)
	}
	events := reporter.snapshot()
	result, ok := findProbeEvent(events, ProbeResult)
	if !ok || result.Outcome != "connection failed" || result.Err == nil || result.Success || result.SizeKnown {
		t.Fatalf("TCP failure event = %+v, want failed connection result", result)
	}
	finished, ok := findProbeEvent(events, ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 0 {
		t.Fatalf("TCP failure summary = %+v, want 1/0", finished.Summary)
	}
}

func TestUDPProbeReportsResponseTimeout(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close UDP listener: %v", err)
		}
	})
	received := make(chan error, 1)
	go func() {
		buffer := make([]byte, 1024)
		_, _, err := listener.ReadFromUDP(buffer)
		received <- err
	}()

	cfg := &AppConfig{
		Target:  "127.0.0.1",
		Port:    listener.LocalAddr().(*net.UDPAddr).Port,
		Count:   1,
		IPv4:    true,
		Timeout: 50,
	}
	reporter := &probeEventRecorder{}
	if err := RunUDP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run UDP timeout probe: %v", err)
	}
	select {
	case err := <-received:
		if err != nil {
			t.Fatalf("read UDP probe: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("UDP server did not receive the probe")
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "no response" || result.Err == nil || result.Success || !result.SizeKnown || result.SizeBytes != len("ping") || result.SizeKind != "UDP payload" {
		t.Fatalf("UDP timeout event = %+v, want unsuccessful no-response result", result)
	}
}

func TestUDPProbeReportsDialFailureWithoutKnownSize(t *testing.T) {
	cfg := &AppConfig{Target: "127.0.0.1", Port: -1, Count: 1, Timeout: 500}
	reporter := &probeEventRecorder{}
	if err := RunUDP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run invalid UDP probe: %v", err)
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "dial failed" || result.Err == nil || result.SizeKnown {
		t.Fatalf("UDP dial failure event = %+v, want failed dial with unknown size", result)
	}
}

func TestProbeRunnersReportSummaryAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("TCP", func(t *testing.T) {
		dialer := tcpDialerFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
			return nil, ctx.Err()
		})
		reporter := &probeEventRecorder{}
		cfg := &AppConfig{Target: "127.0.0.1", Port: 443, Timeout: 500}
		if err := runTCPWithDialer(ctx, cfg, reporter, "tcp4", dialer); err != nil {
			t.Fatalf("run canceled TCP probes: %v", err)
		}
		assertCanceledSummary(t, reporter)
	})

	t.Run("UDP", func(t *testing.T) {
		reporter := &probeEventRecorder{}
		cfg := &AppConfig{Target: "127.0.0.1", Port: 53, Timeout: 500}
		if err := RunUDP(ctx, cfg, reporter); err != nil {
			t.Fatalf("run canceled UDP probes: %v", err)
		}
		assertCanceledSummary(t, reporter)
	})
}

func assertCanceledSummary(t *testing.T, reporter *probeEventRecorder) {
	t.Helper()
	finished, ok := findProbeEvent(reporter.snapshot(), ProbeFinished)
	if !ok || finished.Summary.Attempted != 1 || finished.Summary.Received != 0 || finished.Summary.HasRTT || finished.Summary.HasJitter {
		t.Fatalf("completion event = %+v, want canceled 1/0 summary without RTT or jitter", finished)
	}
}
