// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxRouteInterfaceOptionValue(t *testing.T) {
	for _, test := range []struct {
		name       string
		ipv6       bool
		wantLevel  int
		wantOption int
	}{
		{name: "IPv4", wantLevel: unix.IPPROTO_IP, wantOption: unix.IP_UNICAST_IF},
		{name: "IPv6", ipv6: true, wantLevel: unix.IPPROTO_IPV6, wantOption: unix.IPV6_UNICAST_IF},
	} {
		t.Run(test.name, func(t *testing.T) {
			level, option, got, err := linuxRouteInterfaceOption(test.ipv6, 7)
			if err != nil {
				t.Fatalf("linuxRouteInterfaceOption() error = %v", err)
			}
			if level != test.wantLevel || option != test.wantOption {
				t.Fatalf("socket option = (%d, %d), want (%d, %d)", level, option, test.wantLevel, test.wantOption)
			}
			var optionBytes [4]byte
			binary.NativeEndian.PutUint32(optionBytes[:], uint32(int32(got)))
			if value := binary.BigEndian.Uint32(optionBytes[:]); value != 7 {
				t.Fatalf("interface option bytes = %x, represent %d; want network-order index 7", optionBytes, value)
			}
		})
	}
}

func TestLinuxRouteScopeIDUsesResolvedLinkLocalInterface(t *testing.T) {
	iface := &net.Interface{Index: 12, Name: "test0"}
	if got := linuxRouteScopeID(routeDestination{Zone: "test0", Interface: iface}); got != 12 {
		t.Fatalf("scope ID = %d, want interface index 12", got)
	}
	if got := linuxRouteScopeID(routeDestination{Interface: iface}); got != 0 {
		t.Fatalf("scope ID for unzoned destination = %d, want 0", got)
	}
}

func TestProbeRouteHopLoopbackDoesNotRequireRawSocket(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close loopback listener: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	hopIP, reached, err := probeRouteHop(ctx, net.IPv4(127, 0, 0, 1), port, 1, 2*time.Second)
	if err != nil {
		t.Fatalf("probe loopback without a raw socket: %v", err)
	}
	if !reached {
		t.Fatalf("probe loopback did not mark the destination reached; hop=%v", hopIP)
	}
	if !hopIP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("probe returned hop %v, want 127.0.0.1", hopIP)
	}
}

func TestTraceRouteLoopbackReportsDestination(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close loopback listener: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := &AppConfig{Target: "127.0.0.1", Port: port, MaxHops: 1, Timeout: 100, Interface: "lo"}
	reporter := &routeEventRecorder{}
	if err := TraceRoute(ctx, cfg, true, reporter); err != nil {
		t.Fatalf("trace route to loopback: %v", err)
	}
	if _, ok := findRouteEvent(reporter.events, RouteReached); !ok {
		t.Fatalf("traceroute events = %+v, want destination reached", reporter.events)
	}
}

func TestTraceRouteIPv6LoopbackReportsDestination(t *testing.T) {
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close loopback listener: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cfg := &AppConfig{Target: "::1", Port: port, MaxHops: 1, Timeout: 100, IPv6: true, Interface: "lo"}
	reporter := &routeEventRecorder{}
	if err := TraceRoute(ctx, cfg, true, reporter); err != nil {
		t.Fatalf("trace route to IPv6 loopback: %v", err)
	}
	if _, ok := findRouteEvent(reporter.events, RouteReached); !ok {
		t.Fatalf("IPv6 traceroute events = %+v, want destination reached", reporter.events)
	}
}
