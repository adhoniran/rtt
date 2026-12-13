// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestResolveIPv4AcceptsIPv4Literal(t *testing.T) {
	got, err := resolveIPv4("192.0.2.10")
	if err != nil {
		t.Fatalf("resolveIPv4() error = %v", err)
	}
	if want := netip.MustParseAddr("192.0.2.10"); got != want {
		t.Fatalf("resolveIPv4() = %s, want %s", got, want)
	}
}

func TestResolveIPv4UnmapsIPv4MappedLiteral(t *testing.T) {
	got, err := resolveIPv4("::ffff:192.0.2.10")
	if err != nil {
		t.Fatalf("resolveIPv4() error = %v", err)
	}
	if want := netip.MustParseAddr("192.0.2.10"); got != want {
		t.Fatalf("resolveIPv4() = %s, want unmapped %s", got, want)
	}
}

func TestResolveIPv4RejectsIPv6Literal(t *testing.T) {
	if got, err := resolveIPv4("2001:db8::1"); err == nil {
		t.Fatalf("resolveIPv4() = %s, want an error for an IPv6-only address", got)
	}
}

func TestResolveIPv4ResolvesLocalHostname(t *testing.T) {
	got, err := resolveIPv4("localhost")
	if err != nil {
		t.Fatalf("resolveIPv4(localhost): %v", err)
	}
	if !got.Is4() {
		t.Fatalf("resolveIPv4(localhost) = %s, want IPv4", got)
	}
}

func TestFindInterfaceForLoopback(t *testing.T) {
	iface, localIP, err := findInterfaceFor(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatalf("findInterfaceFor(loopback): %v", err)
	}
	if localIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("local IP = %s, want 127.0.0.1", localIP)
	}
	if iface == nil || iface.Name == "" {
		t.Fatalf("interface = %v, want a named loopback interface", iface)
	}
}

type fakeARPRequester struct {
	deadline    time.Time
	deadlineErr error
	requestErr  error
	requestedIP netip.Addr
	requestCall int
}

func (c *fakeARPRequester) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	return c.deadlineErr
}

func (c *fakeARPRequester) Request(ip netip.Addr) error {
	c.requestedIP = ip
	c.requestCall++
	return c.requestErr
}

func TestSendARPRequestSetsDeadlineAndRequestsAddress(t *testing.T) {
	client := &fakeARPRequester{}
	dstIP := netip.MustParseAddr("192.0.2.10")
	started := time.Now()
	if err := sendARPRequest(client, dstIP, 250*time.Millisecond); err != nil {
		t.Fatalf("sendARPRequest(): %v", err)
	}
	if !client.deadline.After(started.Add(200 * time.Millisecond)) {
		t.Fatalf("deadline = %s, want approximately 250ms after start", client.deadline)
	}
	if client.requestCall != 1 || client.requestedIP != dstIP {
		t.Fatalf("request = %s (called %d times), want %s once", client.requestedIP, client.requestCall, dstIP)
	}
}

func TestSendARPRequestPropagatesErrors(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		wantErr := errors.New("deadline failed")
		client := &fakeARPRequester{deadlineErr: wantErr}
		if err := sendARPRequest(client, netip.MustParseAddr("192.0.2.10"), time.Second); !errors.Is(err, wantErr) {
			t.Fatalf("sendARPRequest() error = %v, want %v", err, wantErr)
		}
		if client.requestCall != 0 {
			t.Fatalf("request called %d times after deadline error, want 0", client.requestCall)
		}
	})

	t.Run("request", func(t *testing.T) {
		wantErr := errors.New("request failed")
		client := &fakeARPRequester{requestErr: wantErr}
		if err := sendARPRequest(client, netip.MustParseAddr("192.0.2.10"), time.Second); !errors.Is(err, wantErr) {
			t.Fatalf("sendARPRequest() error = %v, want %v", err, wantErr)
		}
	})
}
