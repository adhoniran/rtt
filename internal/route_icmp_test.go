// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func TestICMPRouteQuoteMatchesProbe(t *testing.T) {
	destination := net.IPv4(192, 0, 2, 1)
	sequence := 1234
	probeMessage := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: 42, Seq: sequence, Data: []byte("rtt-traceroute")},
	}
	probe, err := probeMessage.Marshal(nil)
	if err != nil {
		t.Fatalf("marshal probe: %v", err)
	}

	quotedPacket := make([]byte, 20+len(probe))
	quotedPacket[0] = 0x45
	quotedPacket[9] = 1
	copy(quotedPacket[16:20], destination.To4())
	copy(quotedPacket[20:], probe)

	if !icmpRouteQuoteMatches(quotedPacket, destination, sequence) {
		t.Fatal("expected quote to match destination and probe sequence")
	}
	if icmpRouteQuoteMatches(quotedPacket, net.IPv4(192, 0, 2, 2), sequence) {
		t.Fatal("quote matched a different destination")
	}
	if icmpRouteQuoteMatches(quotedPacket, destination, sequence+1) {
		t.Fatal("quote matched a different probe sequence")
	}
	if icmpRouteQuoteMatches(quotedPacket[:27], destination, sequence) {
		t.Fatal("truncated quote matched a probe")
	}
}

func TestRoutePeerIPAcceptsIPAndUDPAddresses(t *testing.T) {
	want := net.ParseIP("2001:db8::1")
	for _, test := range []struct {
		name    string
		address net.Addr
		valid   bool
	}{
		{name: "IP address", address: &net.IPAddr{IP: want}, valid: true},
		{name: "UDP address", address: &net.UDPAddr{IP: want, Port: 0}, valid: true},
		{name: "nil IP address", address: &net.IPAddr{}, valid: false},
		{name: "unsupported address", address: &net.TCPAddr{IP: want}, valid: false},
		{name: "nil address", address: nil, valid: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := routePeerIP(test.address)
			if ok != test.valid {
				t.Fatalf("routePeerIP() valid = %t, want %t", ok, test.valid)
			}
			if ok && !got.Equal(want) {
				t.Fatalf("routePeerIP() = %s, want %s", got, want)
			}
		})
	}
}

func TestICMPv6RouteQuoteMatchesProbe(t *testing.T) {
	destination := net.ParseIP("2001:db8::1")
	identifier, sequence := 42, 1234
	quotedPacket := make([]byte, 48)
	quotedPacket[0] = 0x60
	quotedPacket[6] = 58
	copy(quotedPacket[24:40], destination.To16())
	quotedPacket[40] = 128
	binary.BigEndian.PutUint16(quotedPacket[44:46], uint16(identifier))
	binary.BigEndian.PutUint16(quotedPacket[46:48], uint16(sequence))

	if !icmpv6RouteQuoteMatches(quotedPacket, destination, identifier, sequence) {
		t.Fatal("expected IPv6 quote to match destination and probe identifiers")
	}
	if icmpv6RouteQuoteMatches(quotedPacket, net.ParseIP("2001:db8::2"), identifier, sequence) {
		t.Fatal("IPv6 quote matched a different destination")
	}
	if icmpv6RouteQuoteMatches(quotedPacket, destination, identifier, sequence+1) {
		t.Fatal("IPv6 quote matched a different sequence")
	}
	if icmpv6RouteQuoteMatches(quotedPacket, destination, identifier+1, sequence) {
		t.Fatal("IPv6 quote matched a different identifier")
	}
	if icmpv6RouteQuoteMatches(quotedPacket[:47], destination, identifier, sequence) {
		t.Fatal("truncated IPv6 quote matched a probe")
	}
}

func TestRunRouteProbesExecutesThreeProbesPerHop(t *testing.T) {
	calls := 0
	destination := net.IPv4(192, 0, 2, 1)
	results, err := runRouteProbes(context.Background(), func(int) (net.IP, bool, error) {
		calls++
		return destination, calls == 1, nil
	})
	if err != nil {
		t.Fatalf("run route probes: %v", err)
	}
	if calls != routeProbesPerHop {
		t.Fatalf("ran %d probes, want %d", calls, routeProbesPerHop)
	}
	if len(results) != routeProbesPerHop {
		t.Fatalf("got %d probe results, want %d", len(results), routeProbesPerHop)
	}
	if !results[0].reached {
		t.Fatal("first probe should report reaching the destination")
	}
}

func TestRunRouteProbesStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0

	results, err := runRouteProbes(ctx, func(int) (net.IP, bool, error) {
		calls++
		return nil, false, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runRouteProbes() error = %v, want context.Canceled", err)
	}
	if calls != 0 || len(results) != 0 {
		t.Fatalf("cancelled route ran %d probes and returned %d results, want neither", calls, len(results))
	}
}

func TestRunRouteProbesPreservesProbeErrors(t *testing.T) {
	wantErr := errors.New("probe failed")
	results, err := runRouteProbes(context.Background(), func(int) (net.IP, bool, error) {
		return nil, false, wantErr
	})
	if err != nil {
		t.Fatalf("runRouteProbes() error = %v, want per-probe error only", err)
	}
	if len(results) != routeProbesPerHop {
		t.Fatalf("got %d results, want %d", len(results), routeProbesPerHop)
	}
	for i, result := range results {
		if !errors.Is(result.err, wantErr) {
			t.Errorf("probe %d error = %v, want %v", i, result.err, wantErr)
		}
	}
}

func TestRouteEventProbesPreserveRespondersAndErrors(t *testing.T) {
	wantErr := errors.New("socket setup failed")
	results := []routeProbeResult{
		{hopIP: net.IPv4(192, 0, 2, 1), rtt: 10 * time.Millisecond},
		{err: os.ErrDeadlineExceeded},
		{err: wantErr},
	}
	probes := routeEventProbes(results)
	if len(probes) != len(results) {
		t.Fatalf("got %d route events, want %d", len(probes), len(results))
	}
	if probes[0].Address != "192.0.2.1" || probes[0].RTT != 10*time.Millisecond {
		t.Fatalf("response event = %+v, want address and RTT preserved", probes[0])
	}
	if !probes[1].Timeout || probes[1].Err == nil {
		t.Fatalf("timeout event = %+v, want timeout status and source error", probes[1])
	}
	if probes[2].Timeout || !errors.Is(probes[2].Err, wantErr) {
		t.Fatalf("operational error event = %+v, want original error", probes[2])
	}
}

type routeEventRecorder struct {
	events []RouteEvent
}

func (r *routeEventRecorder) ReportRoute(event RouteEvent) {
	r.events = append(r.events, event)
}

func findRouteEvent(events []RouteEvent, kind RouteEventKind) (RouteEvent, bool) {
	for _, event := range events {
		if event.Kind == kind {
			return event, true
		}
	}
	return RouteEvent{}, false
}
