// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"
)

func TestMakeWindowsNeighborRowLayoutAndIPv4Address(t *testing.T) {
	if got := unsafe.Sizeof(mibIPNetRow2{}); got != 88 {
		t.Fatalf("MIB_IPNET_ROW2 size = %d, want 88", got)
	}
	if got := unsafe.Offsetof(mibIPNetRow2{}.interfaceIndex); got != 28 {
		t.Fatalf("MIB_IPNET_ROW2 InterfaceIndex offset = %d, want 28", got)
	}
	if got := unsafe.Offsetof(mibIPNetRow2{}.interfaceLUID); got != 32 {
		t.Fatalf("MIB_IPNET_ROW2 InterfaceLuid offset = %d, want 32", got)
	}
	if got := unsafe.Offsetof(mibIPNetRow2{}.physicalAddress); got != 40 {
		t.Fatalf("MIB_IPNET_ROW2 PhysicalAddress offset = %d, want 40", got)
	}

	target := netip.MustParseAddr("192.0.2.10")
	row, err := makeWindowsNeighborRow(target, 7)
	if err != nil {
		t.Fatalf("makeWindowsNeighborRow(): %v", err)
	}
	if got := binary.LittleEndian.Uint16(row.address[:2]); got != windowsAFInet {
		t.Fatalf("address family = %d, want %d", got, windowsAFInet)
	}
	if got := row.address[4:8]; string(got) != string(target.AsSlice()) {
		t.Fatalf("IPv4 address bytes = %v, want %v", got, target.AsSlice())
	}
	if row.interfaceIndex != 7 {
		t.Fatalf("interface index = %d, want 7", row.interfaceIndex)
	}
}

func TestWindowsObserveNeighborTransitions(t *testing.T) {
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	target := netip.MustParseAddr("fe80::2")
	for _, test := range []struct {
		name         string
		ctx          context.Context
		hardware     net.HardwareAddr
		found        bool
		timeout      time.Duration
		wantHardware net.HardwareAddr
		wantError    error
		wantRTT      bool
	}{
		{name: "reachable neighbor", hardware: hardware, found: true, timeout: time.Second, wantHardware: hardware, wantRTT: true},
		{name: "absent neighbor times out", timeout: 0, wantError: os.ErrDeadlineExceeded},
		{name: "canceled probe remains canceled", ctx: canceledWindowsProbeContext(), timeout: time.Second, wantError: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := test.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			lookup := func(gotTarget netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
				if gotTarget != target || interfaceIndex != 7 {
					t.Fatalf("neighbor lookup target = %s on interface %d, want %s on interface 7", gotTarget, interfaceIndex, target)
				}
				return test.hardware, test.found, nil
			}
			started := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
			nowCalls := 0
			now := func() time.Time {
				nowCalls++
				return started.Add(time.Duration(nowCalls) * time.Millisecond)
			}
			gotHardware, rtt, err := windowsObserveNeighborWithClock(ctx, started, test.timeout, target, 7, now, lookup)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("windowsObserveNeighbor() error = %v, want %v", err, test.wantError)
			}
			if gotHardware.String() != test.wantHardware.String() || (rtt > 0) != test.wantRTT {
				t.Errorf("windowsObserveNeighbor() = (%s, %s), want hardware %s, positive RTT=%t", gotHardware, rtt, test.wantHardware, test.wantRTT)
			}
		})
	}
}

func TestWindowsObserveNeighborPollsForARPResolution(t *testing.T) {
	target := netip.MustParseAddr("fe80::2")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	lookupCount := 0
	lookupNeighbor := func(gotTarget netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
		if gotTarget != target || interfaceIndex != 7 {
			t.Fatalf("neighbor lookup target = %s on interface %d, want %s on interface 7", gotTarget, interfaceIndex, target)
		}
		lookupCount++
		if lookupCount == 1 {
			return nil, false, nil
		}
		return hardware, true, nil
	}
	gotHardware, rtt, err := windowsObserveNeighbor(context.Background(), time.Now(), time.Second, target, 7, lookupNeighbor)
	if err != nil {
		t.Fatalf("windowsObserveNeighbor() error = %v, want ARP resolution", err)
	}
	if lookupCount != 2 {
		t.Fatalf("neighbor lookup count = %d, want 2 polls", lookupCount)
	}
	if gotHardware.String() != hardware.String() || rtt <= 0 {
		t.Fatalf("windowsObserveNeighbor() = (%s, %s), want resolved MAC and positive RTT", gotHardware, rtt)
	}
}

func TestWindowsObserveNeighborPropagatesLookupErrors(t *testing.T) {
	target := netip.MustParseAddr("fe80::2")
	lookupErr := errors.New("neighbor lookup failed")
	lookupNeighbor := func(netip.Addr, int) (net.HardwareAddr, bool, error) {
		return nil, false, lookupErr
	}
	gotHardware, rtt, err := windowsObserveNeighbor(context.Background(), time.Now(), 0, target, 7, lookupNeighbor)
	if !errors.Is(err, lookupErr) {
		t.Fatalf("windowsObserveNeighbor() error = %v, want lookup error", err)
	}
	if len(gotHardware) != 0 || rtt != 0 {
		t.Fatalf("windowsObserveNeighbor() = (%s, %s), want empty result", gotHardware, rtt)
	}
}

func canceledWindowsProbeContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestWindowsNeighborStateHasCachedAddress(t *testing.T) {
	for _, test := range []struct {
		state uint32
		want  bool
	}{
		{state: 0, want: false},
		{state: 1, want: false},
		{state: windowsNeighborProbe, want: true},
		{state: windowsNeighborDelay, want: true},
		{state: windowsNeighborStale, want: true},
		{state: windowsNeighborReachable, want: true},
		{state: windowsNeighborPermanent, want: true},
		{state: 7, want: false},
	} {
		if got := windowsNeighborStateHasCachedAddress(test.state); got != test.want {
			t.Errorf("windowsNeighborStateHasCachedAddress(%d) = %t, want %t", test.state, got, test.want)
		}
	}
}

func TestWindowsNeighborCacheEntryPreservesState(t *testing.T) {
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	row := mibIPNetRow2{state: windowsNeighborStale, physicalAddressLength: uint32(len(hardware))}
	copy(row.physicalAddress[:], hardware)

	entry, found, err := windowsNeighborEntryFromRow(row, true)
	if err != nil {
		t.Fatalf("windowsNeighborEntryFromRow() error = %v", err)
	}
	if !found || entry.Hardware.String() != hardware.String() || entry.State != windowsNeighborStale {
		t.Fatalf("cache entry = %+v, found=%t; want MAC %s and stale state", entry, found, hardware)
	}
}

func TestMakeWindowsNeighborRowIncludesIPv6Scope(t *testing.T) {
	target := netip.MustParseAddr("fe80::1%test-if")
	row, err := makeWindowsNeighborRow(target, 12)
	if err != nil {
		t.Fatalf("makeWindowsNeighborRow(): %v", err)
	}
	if got := binary.LittleEndian.Uint16(row.address[:2]); got != windowsAFInet6 {
		t.Fatalf("address family = %d, want %d", got, windowsAFInet6)
	}
	if got := row.address[8:24]; string(got) != string(target.WithZone("").AsSlice()) {
		t.Fatalf("IPv6 address bytes = %v, want %v", got, target.WithZone("").AsSlice())
	}
	if got := binary.LittleEndian.Uint32(row.address[24:28]); got != 12 {
		t.Fatalf("IPv6 scope ID = %d, want 12", got)
	}
}
