// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build integration && linux

package internal

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

func TestNDPIntegrationToConfiguredNeighbor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("run this integration test as an unprivileged user")
	}
	targetValue := os.Getenv("RTT_NDP_TEST_TARGET")
	if targetValue == "" {
		t.Skip("set RTT_NDP_TEST_TARGET to an IPv6 neighbor on the local link")
	}
	target, err := resolveIPv6(targetValue)
	if err != nil {
		t.Fatalf("resolve NDP target: %v", err)
	}
	iface, localIP, err := findNDPInterface(target, os.Getenv("RTT_NDP_TEST_INTERFACE"))
	if err != nil {
		t.Fatalf("find NDP interface: %v", err)
	}
	prober, _, err := newNDPProber(iface, localIP)
	if err != nil {
		t.Fatalf("create NDP prober: %v", err)
	}
	t.Cleanup(func() {
		if err := prober.Close(); err != nil {
			t.Errorf("close NDP prober: %v", err)
		}
	})
	cachedNeighbor, err := linuxNeighborAddress(context.Background(), unix.AF_INET6, iface.Index, target)
	if err != nil {
		t.Fatalf("inspect initial neighbor cache: %v", err)
	}
	result, err := prober.Probe(context.Background(), target, 2*time.Second)
	if err != nil {
		if result.CacheEntry && errors.Is(err, os.ErrDeadlineExceeded) {
			cacheStatus := "became available during the probe"
			if len(cachedNeighbor) > 0 {
				cacheStatus = "was already present before the probe"
			}
			t.Logf("no fresh NDP update was observed; the cache entry %s (%s) was reported as informational only", cacheStatus, result.Hardware)
			return
		}
		t.Fatalf("probe NDP neighbor without elevation: %v", err)
	}
	if len(result.Hardware) == 0 {
		t.Fatal("NDP probe returned no link-layer address")
	}
	if !target.Is6() || target.Is4In6() {
		t.Fatalf("invalid NDP target %s", target)
	}
}
