// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build integration

package internal

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestNDPIntegrationToConfiguredNeighbor(t *testing.T) {
	targetValue := os.Getenv("RTT_NDP_TEST_TARGET")
	if targetValue == "" {
		t.Skip("set RTT_NDP_TEST_TARGET to an IPv6 neighbor on the local link")
	}
	interfaceName := os.Getenv("RTT_NDP_TEST_INTERFACE")
	if interfaceName == "" {
		t.Skip("set RTT_NDP_TEST_INTERFACE to the local-link interface")
	}
	expect := os.Getenv("RTT_NDP_TEST_EXPECT")
	if expect == "" {
		t.Skip("set RTT_NDP_TEST_EXPECT to response, timeout, or cache")
	}

	timeout := 1500 * time.Millisecond
	if timeoutValue := os.Getenv("RTT_NDP_TEST_TIMEOUT_MS"); timeoutValue != "" {
		timeoutMilliseconds, err := strconv.Atoi(timeoutValue)
		if err != nil || timeoutMilliseconds <= 0 {
			t.Fatalf("invalid RTT_NDP_TEST_TIMEOUT_MS %q", timeoutValue)
		}
		timeout = time.Duration(timeoutMilliseconds) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()
	reporter := &probeEventRecorder{}
	count, stopAfter := 1, 0
	if expect == "response" {
		count, stopAfter = 0, 1
	}
	runErr := RunNDP(ctx, &AppConfig{
		Target: targetValue, Interface: interfaceName, Count: count, StopAfter: stopAfter, Timeout: int(timeout / time.Millisecond),
	}, reporter)
	if runErr != nil {
		t.Fatalf("RunNDP() error = %v", runErr)
	}
	events := reporter.snapshot()
	result, ok := findProbeEvent(events, ProbeResult)
	if !ok {
		t.Fatal("RunNDP() did not report a probe result")
	}
	summary, ok := findProbeEvent(events, ProbeFinished)
	if !ok {
		t.Fatal("RunNDP() did not report a summary")
	}

	switch expect {
	case "response":
		if result.Outcome != "neighbor response" || !result.Success || result.MAC == "" || result.RTT <= 0 || result.CacheEntry || !result.SizeKnown {
			t.Fatalf("probe result = %+v; want an observed NDP response with MAC, RTT, and request size, without cache classification", result)
		}
		if summary.Summary.Attempted != 1 || summary.Summary.Received != 1 || !summary.Summary.HasRTT {
			t.Fatalf("probe summary = %+v; want one attempt and one successful response with RTT", summary.Summary)
		}
	case "timeout":
		if result.Outcome != "response unconfirmed" || result.MAC != "" || result.RTT != 0 || result.CacheEntry || result.Success {
			t.Fatalf("probe result = %+v; want timeout without MAC, RTT, cache classification, or success", result)
		}
		if summary.Summary.Attempted != 1 || summary.Summary.Received != 0 || summary.Summary.HasRTT {
			t.Fatalf("probe summary = %+v; want one attempt and no successful response", summary.Summary)
		}
	case "cache":
		if result.Outcome != "response unconfirmed" || result.MAC == "" || result.RTT != 0 || !result.CacheEntry || result.Success || result.SizeKnown {
			t.Fatalf("probe result = %+v; want a pre-existing cache entry without RTT, request size, or success", result)
		}
		if summary.Summary.Attempted != 1 || summary.Summary.Received != 0 || summary.Summary.HasRTT {
			t.Fatalf("probe summary = %+v; cached neighbor must not count as a successful response", summary.Summary)
		}
	default:
		t.Fatalf("unsupported RTT_NDP_TEST_EXPECT %q", expect)
	}
}
