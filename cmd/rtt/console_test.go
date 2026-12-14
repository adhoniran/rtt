// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"rtt/internal"

	"github.com/fatih/color"
)

func enableColorOutputForTest(t *testing.T) {
	t.Helper()
	originalNoColor := color.NoColor
	noColorEnv, hadNoColorEnv := os.LookupEnv("NO_COLOR")
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		t.Fatalf("unset NO_COLOR: %v", err)
	}
	color.NoColor = false
	t.Cleanup(func() {
		color.NoColor = originalNoColor
		if hadNoColorEnv {
			if err := os.Setenv("NO_COLOR", noColorEnv); err != nil {
				t.Errorf("restore NO_COLOR: %v", err)
			}
		} else if err := os.Unsetenv("NO_COLOR"); err != nil {
			t.Errorf("clear NO_COLOR: %v", err)
		}
	})
}

func TestConsoleReporterFormatsProbeEventsAndSummary(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{Jitter: true}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{Kind: internal.ProbeStarted, Protocol: "ICMP", Target: "example.test", Address: "2001:db8::1"})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "ICMP", Target: "example.test (2001:db8::1)",
		Sequence: 4, Outcome: "reply", RTT: 1234 * time.Microsecond,
		SizeBytes: 64, SizeKind: "ICMP message", SizeKnown: true, Success: true,
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeFinished,
		Summary: internal.ProbeSummary{
			Target: "example.test", Protocol: "ICMP", Attempted: 2, Received: 1,
			MinRTT: time.Millisecond, AvgRTT: time.Millisecond, MaxRTT: time.Millisecond,
			HasRTT: true, Jitter: time.Microsecond, HasJitter: true,
		},
	})

	for _, expected := range []string{
		"PING example.test (2001:db8::1):",
		"[ICMP] example.test (2001:db8::1) seq=4 reply time=1.23ms size=64B (ICMP message)",
		"--- example.test ICMP statistics ---",
		"Probes attempted: 2",
		"Probes received: 1",
		"Probe loss: 50.0%",
		"RTT min/avg/max/stddev: 1.00ms/1.00ms/1.00ms/0.00ms",
		"Jitter (mean absolute RTT change in probe sequence order): 0.00ms",
	} {
		if !strings.Contains(stdout.String(), expected) {
			t.Errorf("console output missing %q:\n%s", expected, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestConsoleReporterUsesUniformProbeLineForARPAndNDP(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "ARP", Target: "router (192.0.2.1)",
		Sequence: 1, Outcome: "send error", Err: errors.New("send failed"),
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)",
		Sequence: 1, Outcome: "neighbor response", RTT: time.Millisecond, Success: true,
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind:    internal.ProbeFinished,
		Summary: internal.ProbeSummary{Target: "router (fe80::1)", Protocol: "NDP"},
	})

	for _, expected := range []string{
		"[ARP] router (192.0.2.1) seq=1 send error: send failed",
		"[NDP] router (fe80::1) seq=1 neighbor response time=1.00ms (observed; not exclusive causality)",
		"--- router (fe80::1) NDP statistics ---",
	} {
		if !strings.Contains(stdout.String(), expected) {
			t.Errorf("console output missing %q:\n%s", expected, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestConsoleReporterDistinguishesNDPProbeOutcomes(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 1,
		Outcome: "neighbor response", RTT: time.Millisecond, MAC: "00:11:22:33:44:55", Success: true,
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 2,
		Outcome: "response unconfirmed",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 3,
		Outcome: "response unconfirmed",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 4,
		Outcome: "probe error", Err: errors.New("permission denied"),
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 5,
		Outcome: "neighbor evidence unconfirmed", MAC: "00:11:22:33:44:66",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 6,
		Outcome: "advertisement missing link-layer address",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 7,
		Outcome: "advertisement invalid link-layer address",
	})

	for _, expected := range []string{
		"[NDP] router (fe80::1) seq=1 neighbor response from [00:11:22:33:44:55] time=1.00ms (observed; not exclusive causality)",
		"[NDP] router (fe80::1) seq=2 response unconfirmed (no fresh NDP confirmation before timeout; reachability unknown)",
		"[NDP] router (fe80::1) seq=3 response unconfirmed",
		"[NDP] router (fe80::1) seq=4 probe error: permission denied",
		"[NDP] router (fe80::1) seq=5 neighbor evidence unconfirmed from [00:11:22:33:44:66] (observed neighbor evidence cannot be correlated to this probe; no RTT or received count)",
		"[NDP] router (fe80::1) seq=6 advertisement missing link-layer address (Neighbor Advertisement omitted the target link-layer address; no RTT or received count)",
		"[NDP] router (fe80::1) seq=7 advertisement invalid link-layer address (Neighbor Advertisement had an invalid target link-layer address; no RTT or received count)",
		"NDP guidance: try another local IPv6 neighbor, or wait for an existing neighbor-cache entry to expire; its lifetime depends on OS and network settings, so there is no fixed wait time.",
	} {
		if !strings.Contains(stdout.String(), expected) {
			t.Errorf("console output missing %q:\n%s", expected, stdout.String())
		}
	}
	if strings.Count(stdout.String(), "NDP guidance:") != 1 {
		t.Errorf("NDP guidance was not shown exactly once:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "offline") || strings.Contains(stdout.String(), "cache caused") {
		t.Errorf("console inferred a cause or host status without evidence:\n%s", stdout.String())
	}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, "seq=5") || strings.Contains(line, "seq=6") || strings.Contains(line, "seq=7") {
			if strings.Contains(line, "time=") || strings.Contains(line, "[CACHE]") {
				t.Errorf("uncorrelated NDP evidence was reported with RTT or cache status: %s", line)
			}
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestConsoleReporterPreservesNDPOutcomeDistinctionsInCiscoMode(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{Cisco: true}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 1,
		Outcome: "neighbor response", Success: true,
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 2,
		Outcome: "response unconfirmed",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 3,
		Outcome: "probe error", Err: errors.New("permission denied"),
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 4,
		Outcome: "response unconfirmed",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 5,
		Outcome: "neighbor evidence unconfirmed",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 6,
		Outcome: "advertisement missing link-layer address",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 7,
		Outcome: "advertisement invalid link-layer address",
	})

	if got, want := stdout.String(), "!?E????"; got != want {
		t.Errorf("Cisco output = %q, want %q", got, want)
	}
	if !strings.Contains(stderr.String(), "Error: [NDP] router (fe80::1) seq=3: permission denied") {
		t.Errorf("Cisco output omitted operational error details:\n%s", stderr.String())
	}
	if strings.Count(stderr.String(), "NDP guidance:") != 1 || !strings.Contains(stderr.String(), "no fixed wait time") {
		t.Errorf("Cisco output omitted the one-time NDP guidance:\n%s", stderr.String())
	}
}

func TestConsoleReporterMarksCachedNDPAsInformationalInBlue(t *testing.T) {
	enableColorOutputForTest(t)

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 1,
		Outcome: "response unconfirmed", MAC: "10:41:21:41:7c:00", CacheEntry: true,
	})

	output := stdout.String()
	for _, expected := range []string{
		"\x1b[34m[NDP] router (fe80::1) seq=1 response unconfirmed [CACHE] from [10:41:21:41:7c:00]",
		"no fresh NDP confirmation before timeout; reachability unknown",
		"NDP guidance:",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("cached NDP output missing %q:\n%q", expected, output)
		}
	}
	if strings.Contains(output, "time=") || strings.Contains(output, "size=") {
		t.Errorf("cached NDP output must not claim a measured RTT or sent-message size:\n%s", output)
	}
	if strings.Contains(output, "offline") || strings.Contains(output, "cache caused") {
		t.Errorf("cached NDP output inferred reachability or cause:\n%s", output)
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestConsoleReporterMarksCachedNDPAsBlueCiscoMarker(t *testing.T) {
	enableColorOutputForTest(t)

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{Cisco: true}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "router (fe80::1)", Sequence: 1,
		Outcome: "response unconfirmed", MAC: "10:41:21:41:7c:00", CacheEntry: true,
	})

	if got, want := stdout.String(), "\x1b[34mC\x1b[0m"; got != want {
		t.Errorf("Cisco cached NDP marker = %q, want blue %q", got, want)
	}
	if !strings.Contains(stderr.String(), "NDP guidance:") {
		t.Errorf("Cisco output omitted cache guidance from stderr: %s", stderr.String())
	}
}

func TestFormatProbeResultUsesCommonProtocolFields(t *testing.T) {
	for _, test := range []struct {
		host     string
		protocol string
		sequence int
		result   string
		want     string
	}{
		{"dns.google (2001:4860:4860::8844)", "ICMP", 1, "reply time=34.05ms", "[ICMP] dns.google (2001:4860:4860::8844) seq=1 reply time=34.05ms"},
		{"dns.google:53 (8.8.8.8)", "TCP", 1, "connected time=34.14ms", "[TCP] dns.google:53 (8.8.8.8) seq=1 connected time=34.14ms"},
		{"router (192.0.2.1)", "ARP", 1, "timeout", "[ARP] router (192.0.2.1) seq=1 timeout"},
	} {
		if got := formatProbeResult(test.host, test.protocol, test.sequence, test.result); got != test.want {
			t.Errorf("formatProbeResult() = %q, want %q", got, test.want)
		}
	}
}

func TestConsoleReporterShowsZeroLengthPayloadAndNDPMessageSize(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "TCP", Target: "localhost:443", Sequence: 1,
		Outcome: "connected", SizeKind: "TCP payload", SizeKnown: true, Success: true,
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "TCP", Target: "localhost:443", Sequence: 2,
		Outcome: "connection failed", SizeKind: "TCP payload",
	})
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "NDP", Target: "fe80::1", Sequence: 1,
		Outcome: "neighbor response", Success: true, SizeBytes: 32, SizeKind: "NDP message", SizeKnown: true,
	})

	output := stdout.String()
	if !strings.Contains(output, "size=0B (TCP payload)") {
		t.Errorf("output missing zero-length TCP payload size:\n%s", output)
	}
	if !strings.Contains(output, "[TCP] localhost:443 seq=2 connection failed") {
		t.Errorf("output missing pre-send TCP failure:\n%s", output)
	}
	if strings.Contains(output, "[TCP] localhost:443 seq=2 connection failed size=") {
		t.Errorf("unknown TCP size was unexpectedly printed for a pre-send failure:\n%s", output)
	}
	if !strings.Contains(output, "[NDP] fe80::1 seq=1 neighbor response time=0.00ms (observed; not exclusive causality) size=32B (NDP message)") {
		t.Errorf("NDP response output omitted the Neighbor Solicitation size:\n%s", output)
	}
}

func TestConsoleReporterShowsTCPPayloadWriteFailureDetails(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{
		Kind: internal.ProbeResult, Protocol: "TCP", Target: "localhost:443", Sequence: 1,
		Outcome: "payload send error", Err: errors.New("write failed"), RTT: 2 * time.Millisecond,
		SizeBytes: 3, SizeKind: "TCP payload", SizeKnown: true,
	})

	for _, expected := range []string{
		"[TCP] localhost:443 seq=1 payload send error time=2.00ms size=3B (TCP payload): write failed",
	} {
		if !strings.Contains(stdout.String(), expected) {
			t.Errorf("console output missing %q:\n%s", expected, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("unexpected stderr output: %s", stderr.String())
	}
}

func TestConsoleReporterWritesDiagnosticsToStderr(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	var stdout, stderr bytes.Buffer
	reporter := newConsoleReporter(&internal.AppConfig{}, &stdout, &stderr)
	reporter.ReportProbe(internal.ProbeEvent{Kind: internal.ProbeDiagnostic, Err: errors.New("socket failed")})
	if got, want := stderr.String(), "Error: socket failed\n"; got != want {
		t.Fatalf("stderr = %q, want %q", got, want)
	}
	if stdout.Len() != 0 {
		t.Fatalf("unexpected stdout output: %s", stdout.String())
	}
}

func TestFormatRouteHopColorsEachResponderAndRetainsFailures(t *testing.T) {
	originalNoColor := color.NoColor
	noColorEnv, hadNoColorEnv := os.LookupEnv("NO_COLOR")
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		t.Fatalf("unset NO_COLOR: %v", err)
	}
	color.NoColor = false
	t.Cleanup(func() {
		color.NoColor = originalNoColor
		if hadNoColorEnv {
			if err := os.Setenv("NO_COLOR", noColorEnv); err != nil {
				t.Errorf("restore NO_COLOR: %v", err)
			}
		} else if err := os.Unsetenv("NO_COLOR"); err != nil {
			t.Errorf("restore NO_COLOR: %v", err)
		}
	})

	cfg := &internal.AppConfig{Numeric: true}
	got := formatRouteHop(cfg, internal.RouteEvent{
		Hop: 3, MeasureTime: true,
		Probes: []internal.RouteProbe{
			{Address: "192.0.2.1", RTT: 10 * time.Millisecond},
			{Address: "192.0.2.1", RTT: 20 * time.Millisecond},
			{Address: "192.0.2.1", RTT: 30 * time.Millisecond},
		},
	})
	want := " 3  \x1b[36m192.0.2.1 10.00ms\x1b[0m  \x1b[33m192.0.2.1 20.00ms\x1b[0m  \x1b[35m192.0.2.1 30.00ms\x1b[0m"
	if got != want {
		t.Fatalf("formatRouteHop() = %q, want %q", got, want)
	}

	got = formatRouteHop(cfg, internal.RouteEvent{
		Hop: 4, MeasureTime: true,
		Probes: []internal.RouteProbe{
			{Timeout: true, Err: errors.New("deadline exceeded")},
			{Err: errors.New("socket setup failed\n")},
			{},
		},
	})
	if want := " 4  *  ! (socket setup failed)  *"; got != want {
		t.Fatalf("formatRouteHop() = %q, want %q", got, want)
	}
}

func TestFormatRouteHopOmitsColorsWhenDisabled(t *testing.T) {
	originalNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = originalNoColor })

	got := formatRouteHop(&internal.AppConfig{Numeric: true}, internal.RouteEvent{
		Hop:    1,
		Probes: []internal.RouteProbe{{Address: "192.0.2.1", RTT: time.Millisecond}},
	})
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("formatRouteHop() contains ANSI color codes when disabled: %q", got)
	}
}

func TestSanitizeTerminalTextRemovesControlAndFormattingCharacters(t *testing.T) {
	if got, want := sanitizeTerminalText("router\x1b[31m\u202e.example\n"), "router[31m.example"; got != want {
		t.Fatalf("sanitizeTerminalText() = %q, want %q", got, want)
	}
}
