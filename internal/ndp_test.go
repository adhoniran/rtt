// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

func TestResolveIPv6AcceptsIPv6Literal(t *testing.T) {
	got, err := resolveIPv6("2001:db8::10")
	if err != nil {
		t.Fatalf("resolveIPv6(): %v", err)
	}
	if want := netip.MustParseAddr("2001:db8::10"); got != want {
		t.Fatalf("resolveIPv6() = %s, want %s", got, want)
	}
}

func TestResolveIPv6RejectsIPv4Literal(t *testing.T) {
	if got, err := resolveIPv6("192.0.2.10"); err == nil {
		t.Fatalf("resolveIPv6() = %s, want an error for an IPv4 address", got)
	}
}

func TestValidateNDPAddress(t *testing.T) {
	for _, test := range []struct {
		address string
		wantErr bool
	}{
		{address: "2001:db8::10"},
		{address: "fe80::10%eth0"},
		{address: "192.0.2.10", wantErr: true},
		{address: "::", wantErr: true},
		{address: "::1", wantErr: true},
		{address: "ff02::1", wantErr: true},
	} {
		t.Run(test.address, func(t *testing.T) {
			err := validateNDPAddress(netip.MustParseAddr(test.address))
			if (err != nil) != test.wantErr {
				t.Fatalf("validateNDPAddress(%s) error = %v, wantErr %t", test.address, err, test.wantErr)
			}
		})
	}
}

func TestValidateNDPNeighborRejectsLocalAddress(t *testing.T) {
	target := netip.MustParseAddr("fe80::1%eth0")
	localIP := netip.MustParseAddr("fe80::1")
	if err := validateNDPNeighbor(target, localIP, "eth0"); err == nil || !strings.Contains(err.Error(), "assigned to local interface eth0") {
		t.Fatalf("validateNDPNeighbor() error = %v, want local-interface error", err)
	}
}

func TestNDPProbeFailureDistinguishesTimeoutFromOperationalError(t *testing.T) {
	for _, test := range []struct {
		name        string
		err         error
		wantOutcome string
		wantErr     bool
	}{
		{name: "timeout", err: os.ErrDeadlineExceeded, wantOutcome: "response unconfirmed"},
		{name: "uncorrelated neighbor evidence", err: errNDPNeighborEvidenceUncorrelated, wantOutcome: "neighbor evidence unconfirmed"},
		{name: "advertisement missing link-layer address", err: errNDPAdvertisementMissingLinkLayerAddress, wantOutcome: "advertisement missing link-layer address"},
		{name: "advertisement invalid link-layer address", err: errNDPAdvertisementInvalidLinkLayerAddress, wantOutcome: "advertisement invalid link-layer address"},
		{name: "operational error", err: errors.New("socket failed"), wantOutcome: "probe error", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			outcome, err := ndpProbeFailure(test.err)
			if outcome != test.wantOutcome {
				t.Errorf("ndpProbeFailure() outcome = %q, want %q", outcome, test.wantOutcome)
			}
			if (err != nil) != test.wantErr {
				t.Errorf("ndpProbeFailure() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestUncorrelatedNDPResultHasNoRTTOrCacheClassification(t *testing.T) {
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	result, err := uncorrelatedNDPResult(hardware)
	if !errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
		t.Fatalf("uncorrelatedNDPResult() error = %v, want uncorrelated neighbor evidence", err)
	}
	if result.Hardware.String() != hardware.String() || result.RTT != 0 || result.CacheEntry {
		t.Fatalf("uncorrelatedNDPResult() = %+v, want MAC only without RTT/cache", result)
	}
}

func TestFindNDPInterfaceRequiresScopeForLinkLocalTarget(t *testing.T) {
	_, _, err := findNDPInterface(netip.MustParseAddr("fe80::1"), "")
	if err == nil || !strings.Contains(err.Error(), "require --interface") {
		t.Fatalf("findNDPInterface() error = %v, want a link-local interface requirement", err)
	}
}

type ndpReadResult struct {
	message        ndp.Message
	controlMessage *ipv6.ControlMessage
	source         netip.Addr
	err            error
}

type fakeNDPConn struct {
	deadline     time.Time
	deadlineErr  error
	writeErr     error
	message      ndp.Message
	writeControl *ipv6.ControlMessage
	destination  netip.Addr
	reads        []ndpReadResult
}

func (c *fakeNDPConn) SetReadDeadline(deadline time.Time) error {
	c.deadline = deadline
	return c.deadlineErr
}

func (c *fakeNDPConn) WriteTo(message ndp.Message, controlMessage *ipv6.ControlMessage, destination netip.Addr) error {
	c.message = message
	c.writeControl = controlMessage
	c.destination = destination
	return c.writeErr
}

func (c *fakeNDPConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	if len(c.reads) == 0 {
		return nil, nil, netip.Addr{}, os.ErrDeadlineExceeded
	}
	result := c.reads[0]
	c.reads = c.reads[1:]
	return result.message, result.controlMessage, result.source, result.err
}

func (*fakeNDPConn) Close() error {
	return nil
}

func TestSendNDPRequestUsesSolicitedNodeMulticastAndAcceptsValidAdvertisement(t *testing.T) {
	target := netip.MustParseAddr("fe80::1%eth0")
	interfaceInfo := &net.Interface{
		Index:        7,
		Name:         "eth0",
		HardwareAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
	}
	wantHardware := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}
	validAdvertisement := &ndp.NeighborAdvertisement{
		Solicited:     true,
		TargetAddress: netip.MustParseAddr("fe80::1"),
		Options: []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Target,
			Addr:      wantHardware,
		}},
	}
	validControlMessage := &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: interfaceInfo.Index}
	conn := &fakeNDPConn{reads: []ndpReadResult{
		{message: &ndp.NeighborAdvertisement{Solicited: true, TargetAddress: netip.MustParseAddr("fe80::2")}, controlMessage: validControlMessage, source: netip.MustParseAddr("fe80::2")},
		{message: &ndp.NeighborAdvertisement{TargetAddress: netip.MustParseAddr("fe80::1")}, controlMessage: validControlMessage, source: netip.MustParseAddr("fe80::1")},
		{message: validAdvertisement, controlMessage: &ipv6.ControlMessage{HopLimit: 64, IfIndex: interfaceInfo.Index}, source: netip.MustParseAddr("fe80::1")},
		{message: validAdvertisement, controlMessage: &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: interfaceInfo.Index + 1}, source: netip.MustParseAddr("fe80::1")},
		{message: validAdvertisement, controlMessage: validControlMessage, source: netip.MustParseAddr("ff02::1")},
		{message: validAdvertisement, controlMessage: validControlMessage, source: netip.MustParseAddr("fe80::1")},
	}}

	gotHardware, rtt, err := sendNDPRequestWithClock(context.Background(), conn, target, interfaceInfo, time.Second, advancingNDPClock())
	if err != nil {
		t.Fatalf("sendNDPRequest() error = %v, want a valid neighbor response", err)
	}
	if gotHardware.String() != wantHardware.String() {
		t.Fatalf("neighbor hardware address = %s, want %s", gotHardware, wantHardware)
	}
	if rtt <= 0 {
		t.Fatalf("RTT = %s, want a positive response time", rtt)
	}
	if !conn.deadline.After(time.Now()) || conn.deadline.After(time.Now().Add(time.Second)) {
		t.Fatalf("read deadline = %s, want approximately one second in the future", conn.deadline)
	}
	wantGroup := netip.MustParseAddr("ff02::1:ff00:1")
	if conn.destination != wantGroup {
		t.Fatalf("destination = %s, want solicited-node multicast %s", conn.destination, wantGroup)
	}
	if conn.writeControl == nil || conn.writeControl.HopLimit != ndp.HopLimit || conn.writeControl.IfIndex != interfaceInfo.Index {
		t.Fatalf("write control message = %+v, want hop limit %d and interface index %d", conn.writeControl, ndp.HopLimit, interfaceInfo.Index)
	}
	request, ok := conn.message.(*ndp.NeighborSolicitation)
	if !ok {
		t.Fatalf("request type = %T, want *ndp.NeighborSolicitation", conn.message)
	}
	if request.TargetAddress != netip.MustParseAddr("fe80::1") {
		t.Fatalf("request target = %s, want zone-free fe80::1", request.TargetAddress)
	}
	if len(request.Options) != 1 {
		t.Fatalf("request options = %d, want one source link-layer option", len(request.Options))
	}
	option, ok := request.Options[0].(*ndp.LinkLayerAddress)
	if !ok || option.Direction != ndp.Source || option.Addr.String() != interfaceInfo.HardwareAddr.String() {
		t.Fatalf("source link-layer option = %#v, want %s", request.Options[0], interfaceInfo.HardwareAddr)
	}
}

func TestSendNDPRequestDoesNotAcceptAdvertisementWithoutTargetLinkLayerAddress(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	for _, test := range []struct {
		name    string
		options []ndp.Option
	}{
		{name: "no options"},
		{name: "source link-layer option", options: []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		}}},
		{name: "empty target link-layer option", options: []ndp.Option{&ndp.LinkLayerAddress{Direction: ndp.Target}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn := &fakeNDPConn{reads: []ndpReadResult{{
				message:        &ndp.NeighborAdvertisement{Solicited: true, TargetAddress: target, Options: test.options},
				controlMessage: &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: 1},
				source:         netip.MustParseAddr("fe80::2"),
			}}}
			hardware, rtt, err := sendNDPRequest(context.Background(), conn, target, &net.Interface{Index: 1, Name: "eth0"}, time.Second)
			if !errors.Is(err, errNDPAdvertisementMissingLinkLayerAddress) {
				t.Fatalf("sendNDPRequest() error = %v, want missing link-layer address", err)
			}
			if len(hardware) != 0 || rtt != 0 {
				t.Fatalf("sendNDPRequest() = (%s, %s), want no MAC and no RTT", hardware, rtt)
			}
			if outcome, probeErr := ndpProbeFailure(err); outcome != "advertisement missing link-layer address" || probeErr != nil {
				t.Fatalf("ndpProbeFailure() = (%q, %v), want an unconfirmed advertisement", outcome, probeErr)
			}
		})
	}
}

func TestSendNDPRequestReturnsTimeoutAndPropagatesErrors(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	interfaceInfo := &net.Interface{Index: 1, Name: "eth0"}

	t.Run("timeout", func(t *testing.T) {
		conn := &fakeNDPConn{}
		_, _, err := sendNDPRequest(context.Background(), conn, target, interfaceInfo, time.Second)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("sendNDPRequest() error = %v, want deadline exceeded", err)
		}
	})

	t.Run("deadline error", func(t *testing.T) {
		wantErr := errors.New("deadline failed")
		conn := &fakeNDPConn{deadlineErr: wantErr}
		if _, _, err := sendNDPRequest(context.Background(), conn, target, interfaceInfo, time.Second); !errors.Is(err, wantErr) {
			t.Fatalf("sendNDPRequest() error = %v, want %v", err, wantErr)
		}
		if conn.message != nil {
			t.Fatal("request was sent after setting the read deadline failed")
		}
	})

	t.Run("write error", func(t *testing.T) {
		wantErr := errors.New("write failed")
		conn := &fakeNDPConn{writeErr: wantErr}
		if _, _, err := sendNDPRequest(context.Background(), conn, target, interfaceInfo, time.Second); !errors.Is(err, wantErr) {
			t.Fatalf("sendNDPRequest() error = %v, want %v", err, wantErr)
		}
	})
}

func TestSendNDPRequestRejectsInvalidTargetLinkLayerAddress(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	conn := &fakeNDPConn{reads: []ndpReadResult{{
		message: &ndp.NeighborAdvertisement{
			Solicited:     true,
			TargetAddress: target,
			Options: []ndp.Option{&ndp.LinkLayerAddress{
				Direction: ndp.Target,
				Addr:      net.HardwareAddr{0x02, 0x00, 0x5e},
			}},
		},
		controlMessage: &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: 1},
		source:         netip.MustParseAddr("2001:db8::2"),
	}}}

	hardware, rtt, err := sendNDPRequest(context.Background(), conn, target, &net.Interface{
		Index: 1, Name: "eth0", HardwareAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
	}, time.Second)
	if !errors.Is(err, errNDPAdvertisementInvalidLinkLayerAddress) {
		t.Fatalf("sendNDPRequest() error = %v, want invalid link-layer address", err)
	}
	if len(hardware) != 0 || rtt != 0 {
		t.Fatalf("sendNDPRequest() = (%s, %s), want no MAC and no RTT", hardware, rtt)
	}
}

func TestSendNDPRequestWaitsForValidAdvertisementAfterMissingAddress(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	hardware := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}
	controlMessage := &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: 1}
	conn := &fakeNDPConn{reads: []ndpReadResult{
		{
			message:        &ndp.NeighborAdvertisement{Solicited: true, TargetAddress: target},
			controlMessage: controlMessage,
			source:         netip.MustParseAddr("2001:db8::2"),
		},
		{
			message: &ndp.NeighborAdvertisement{
				Solicited:     true,
				TargetAddress: target,
				Options: []ndp.Option{&ndp.LinkLayerAddress{
					Direction: ndp.Target,
					Addr:      hardware,
				}},
			},
			controlMessage: controlMessage,
			source:         netip.MustParseAddr("2001:db8::2"),
		},
	}}

	gotHardware, rtt, err := sendNDPRequestWithClock(context.Background(), conn, target, &net.Interface{
		Index: 1, Name: "eth0", HardwareAddr: net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
	}, time.Second, advancingNDPClock())
	if err != nil {
		t.Fatalf("sendNDPRequest() error = %v, want valid advertisement after malformed one", err)
	}
	if gotHardware.String() != hardware.String() || rtt <= 0 {
		t.Fatalf("sendNDPRequest() = (%s, %s), want MAC %s and positive RTT", gotHardware, rtt, hardware)
	}
}

func advancingNDPClock() func() time.Time {
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time {
		now = now.Add(time.Millisecond)
		return now
	}
}

func TestClassifyNDPTimeoutOnlyMarksUnchangedPreexistingNeighborAsCache(t *testing.T) {
	initial := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x01}
	changed := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x00, 0x02}
	initialEntry := ndpNeighborCacheEntry{Hardware: initial, State: 4}
	changedEntry := ndpNeighborCacheEntry{Hardware: changed, State: 4}
	timeoutErr := os.ErrDeadlineExceeded
	for _, test := range []struct {
		name             string
		initialEntry     ndpNeighborCacheEntry
		initialFound     bool
		currentEntry     ndpNeighborCacheEntry
		currentFound     bool
		wantHardware     net.HardwareAddr
		wantCache        bool
		wantUncorrelated bool
	}{
		{name: "same preexisting entry", initialEntry: initialEntry, initialFound: true, currentEntry: initialEntry, currentFound: true, wantHardware: initial, wantCache: true},
		{name: "new entry after timeout", currentEntry: initialEntry, currentFound: true, wantHardware: initial, wantUncorrelated: true},
		{name: "changed MAC", initialEntry: initialEntry, initialFound: true, currentEntry: changedEntry, currentFound: true, wantHardware: changed, wantUncorrelated: true},
		{name: "changed state with same MAC", initialEntry: initialEntry, initialFound: true, currentEntry: ndpNeighborCacheEntry{Hardware: initial, State: 5}, currentFound: true, wantHardware: initial, wantUncorrelated: true},
		{name: "missing entry", initialEntry: initialEntry, initialFound: true},
		{name: "no entry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := classifyNDPTimeout(test.initialEntry, test.initialFound, test.currentEntry, test.currentFound, timeoutErr)
			if result.Hardware.String() != test.wantHardware.String() || result.CacheEntry != test.wantCache || result.RTT != 0 {
				t.Fatalf("classifyNDPTimeout() result = %+v, want hardware %s cache=%t and zero RTT", result, test.wantHardware, test.wantCache)
			}
			if test.wantUncorrelated {
				if !errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
					t.Fatalf("classifyNDPTimeout() error = %v, want uncorrelated evidence", err)
				}
			} else if !errors.Is(err, timeoutErr) {
				t.Fatalf("classifyNDPTimeout() error = %v, want timeout", err)
			}
		})
	}
}

func TestSendNDPRequestIgnoresUnsolicitedAdvertisements(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::1")
	conn := &fakeNDPConn{reads: []ndpReadResult{
		{message: &ndp.NeighborAdvertisement{TargetAddress: target}},
	}}
	_, _, err := sendNDPRequest(context.Background(), conn, target, &net.Interface{Index: 1, Name: "eth0"}, time.Second)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("sendNDPRequest() error = %v, want timeout after ignoring unsolicited advertisement", err)
	}
}
