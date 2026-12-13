// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build integration && linux

package internal

import (
	"context"
	"os"
	"testing"
)

func TestARPIntegrationToConfiguredNeighbor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run this integration test as an unprivileged user")
	}
	target := os.Getenv("RTT_ARP_TEST_TARGET")
	interfaceName := os.Getenv("RTT_ARP_TEST_INTERFACE")
	if target == "" || interfaceName == "" {
		t.Skip("set RTT_ARP_TEST_TARGET and RTT_ARP_TEST_INTERFACE to a local IPv4 neighbor")
	}

	reporter := &probeEventRecorder{}
	cfg := &AppConfig{Target: target, Interface: interfaceName, Count: 1, Timeout: 2000}
	if err := RunARP(context.Background(), cfg, reporter); err != nil {
		t.Fatalf("run ARP probe without elevation: %v", err)
	}
	result, ok := findProbeEvent(reporter.snapshot(), ProbeResult)
	if !ok || result.Outcome != "neighbor response" || !result.Success || result.SizeKnown || result.SizeBytes != 0 || result.SizeKind != "" {
		t.Fatalf("ARP result = %+v, want successful kernel-managed response without an asserted message size", result)
	}
}
