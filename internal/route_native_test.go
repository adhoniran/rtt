// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build darwin || windows

package internal

import (
	"context"
	"net"
	"testing"
)

func TestNativeTraceRouteReachesLoopback(t *testing.T) {
	cfg := &AppConfig{
		Target:    "127.0.0.1",
		IPv4:      true,
		Numeric:   true,
		MaxHops:   1,
		Timeout:   500,
		Interface: loopbackInterfaceName(t, net.IPv4(127, 0, 0, 1)),
	}
	reporter := &routeEventRecorder{}
	if err := TraceRoute(context.Background(), cfg, true, reporter); err != nil {
		t.Fatalf("trace route to IPv4 loopback using interface %q: %v", cfg.Interface, err)
	}
	if _, ok := findRouteEvent(reporter.events, RouteReached); !ok {
		t.Fatalf("native traceroute events = %+v, want destination reached", reporter.events)
	}
}

func loopbackInterfaceName(t *testing.T, target net.IP) string {
	t.Helper()

	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("list network interfaces: %v", err)
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil && ip.Equal(target) {
				return iface.Name
			}
		}
	}
	t.Fatalf("no interface found for loopback address %s", target)
	return ""
}
