// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"strings"
	"testing"
)

func TestICMPProbeLoopback(t *testing.T) {
	cfg := &AppConfig{
		Target:  "127.0.0.1",
		IPv4:    true,
		Count:   1,
		Delay:   1,
		Timeout: 500,
		TTL:     64,
		Size:    56,
		Jitter:  true,
	}
	reporter := &probeEventRecorder{}
	err := RunICMP(context.Background(), cfg, reporter)
	if err != nil {
		lowerError := strings.ToLower(err.Error())
		if strings.Contains(lowerError, "operation not permitted") || strings.Contains(lowerError, "permission denied") {
			t.Skipf("ICMP loopback is unavailable in this environment: %v", err)
		}
		t.Fatalf("run ICMP loopback probe: %v", err)
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "reply" || !result.Success || result.Sequence != 1 || result.SizeBytes != cfg.Size+8 || result.SizeKind != "ICMP message" || !result.SizeKnown {
		t.Fatalf("ICMP result event = %+v, want successful loopback reply", result)
	}
}

func TestICMPProbeIPv6Loopback(t *testing.T) {
	cfg := &AppConfig{
		Target:  "::1",
		IPv6:    true,
		Count:   1,
		Delay:   1,
		Timeout: 500,
		TTL:     64,
		Size:    56,
	}
	reporter := &probeEventRecorder{}
	err := RunICMP(context.Background(), cfg, reporter)
	if err != nil {
		lowerError := strings.ToLower(err.Error())
		if strings.Contains(lowerError, "operation not permitted") || strings.Contains(lowerError, "permission denied") || strings.Contains(lowerError, "address family not supported") || strings.Contains(lowerError, "network is unreachable") {
			t.Skipf("ICMPv6 loopback is unavailable in this environment: %v", err)
		}
		t.Fatalf("run ICMPv6 loopback probe: %v", err)
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "reply" || !result.Success || result.Sequence != 1 || result.SizeBytes != cfg.Size+8 || result.SizeKind != "ICMP message" || !result.SizeKnown {
		t.Fatalf("ICMPv6 result event = %+v, want successful loopback reply", result)
	}
}
