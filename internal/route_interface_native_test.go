// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux || darwin || windows

package internal

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTraceRouteIPv4WithSelectedLoopbackInterface(t *testing.T) {
	iface := routeLoopbackInterface(t, net.IPv4(127, 0, 0, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &AppConfig{Target: "127.0.0.1", IPv4: true, Interface: iface.Name, MaxHops: 1, Timeout: 500}
	reporter := &routeEventRecorder{}
	if err := TraceRoute(ctx, cfg, true, reporter); err != nil {
		t.Fatalf("traceroute to IPv4 loopback on %s: %v", iface.Name, err)
	}
	if _, ok := findRouteEvent(reporter.events, RouteReached); !ok {
		t.Fatalf("IPv4 traceroute events = %+v, want destination reached on interface %s", reporter.events, iface.Name)
	}
}

func TestTraceRouteIPv6WithSelectedLoopbackInterface(t *testing.T) {
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close IPv6 loopback listener: %v", err)
	}

	iface := routeLoopbackInterface(t, net.IPv6loopback)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &AppConfig{Target: "::1", IPv6: true, Interface: iface.Name, MaxHops: 1, Timeout: 500}
	reporter := &routeEventRecorder{}
	if err := TraceRoute(ctx, cfg, true, reporter); err != nil {
		t.Fatalf("traceroute to IPv6 loopback on %s: %v", iface.Name, err)
	}
	if _, ok := findRouteEvent(reporter.events, RouteReached); !ok {
		t.Fatalf("IPv6 traceroute events = %+v, want destination reached on interface %s", reporter.events, iface.Name)
	}
}

func TestTraceRouteIPv6LinkLocalWithoutScopeReturnsActionableError(t *testing.T) {
	cfg := &AppConfig{Target: "fe80::1", IPv6: true, MaxHops: 1, Timeout: 100}
	err := TraceRoute(context.Background(), cfg, true, &routeEventRecorder{})
	if err == nil || !strings.Contains(err.Error(), "requires a zone or --interface") {
		t.Fatalf("traceroute without IPv6 link-local scope error = %v, want actionable scope error", err)
	}
}

func routeLoopbackInterface(t *testing.T, destination net.IP) *net.Interface {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list network interfaces: %v", err)
	}
	for i := range interfaces {
		iface := &interfaces[i]
		source, err := routeSourceAddress(iface, destination)
		if err == nil && source.IsLoopback() {
			return iface
		}
	}
	t.Fatalf("no interface has a loopback source address for %s", destination)
	return nil
}
