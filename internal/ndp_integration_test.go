// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build integration

package internal

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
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
		t.Skip("set RTT_NDP_TEST_EXPECT to uncorrelated, timeout, or cache")
	}

	target, err := resolveIPv6(targetValue)
	if err != nil {
		t.Fatalf("resolve NDP target: %v", err)
	}
	if err := validateNDPAddress(target); err != nil {
		t.Fatalf("validate NDP target: %v", err)
	}
	iface, localIP, err := findNDPInterface(target, interfaceName)
	if err != nil {
		t.Fatalf("find NDP interface: %v", err)
	}
	if err := validateNDPNeighbor(target, localIP, iface.Name); err != nil {
		t.Fatalf("validate NDP neighbor: %v", err)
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
	result, probeErr := prober.Probe(ctx, target, timeout)

	switch expect {
	case "uncorrelated":
		if !errors.Is(probeErr, errNDPNeighborEvidenceUncorrelated) || len(result.Hardware) == 0 || result.RTT != 0 || result.CacheEntry {
			t.Fatalf("probe result = %+v, error = %v; want uncorrelated neighbor evidence with MAC, no RTT, and no cache classification", result, probeErr)
		}
	case "timeout":
		if isDarwinNDPRouteUnavailable(runtime.GOOS, probeErr) {
			t.Skipf("macOS runner has no route for NDP multicast on interface %s; timeout behavior was not exercised: %v", iface.Name, probeErr)
		}
		if !isNDPTimeout(probeErr) || len(result.Hardware) != 0 || result.RTT != 0 || result.CacheEntry {
			t.Fatalf("probe result = %+v, error = %v; want timeout without MAC, RTT, or cache classification", result, probeErr)
		}
	case "cache":
		if !errors.Is(probeErr, os.ErrDeadlineExceeded) || len(result.Hardware) == 0 || result.RTT != 0 || !result.CacheEntry {
			t.Fatalf("probe result = %+v, error = %v; want pre-existing cache entry without RTT", result, probeErr)
		}
	default:
		t.Fatalf("unsupported RTT_NDP_TEST_EXPECT %q", expect)
	}
}

func isDarwinNDPRouteUnavailable(goos string, err error) bool {
	if goos != "darwin" || err == nil {
		return false
	}
	errorText := strings.ToLower(err.Error())
	return strings.Contains(errorText, "send neighbor solicitation:") && strings.Contains(errorText, "no route to host")
}

func TestIsDarwinNDPRouteUnavailable(t *testing.T) {
	for _, test := range []struct {
		name string
		goos string
		err  error
		want bool
	}{
		{name: "Darwin send has no route", goos: "darwin", err: errors.New("send Neighbor Solicitation: sendmsg: no route to host"), want: true},
		{name: "Darwin read error is not skipped", goos: "darwin", err: errors.New("read neighbor advertisement: no route to host")},
		{name: "other Darwin send error is not skipped", goos: "darwin", err: errors.New("send Neighbor Solicitation: permission denied")},
		{name: "Linux no-route error is not skipped", goos: "linux", err: errors.New("send Neighbor Solicitation: no route to host")},
		{name: "nil error is not skipped", goos: "darwin"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isDarwinNDPRouteUnavailable(test.goos, test.err); got != test.want {
				t.Fatalf("isDarwinNDPRouteUnavailable() = %t, want %t", got, test.want)
			}
		})
	}
}
