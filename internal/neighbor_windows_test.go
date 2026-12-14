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

func TestWindowsNDPEntryChangesAreUnconfirmed(t *testing.T) {
	initial := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	changed := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x66}
	for _, test := range []struct {
		name                  string
		initialFound          bool
		cacheEntryDisappeared bool
		currentHardware       net.HardwareAddr
		want                  bool
	}{
		{name: "newly observed entry", currentHardware: initial, want: true},
		{name: "unchanged pre-existing cache", initialFound: true, currentHardware: initial, want: false},
		{name: "changed hardware address", initialFound: true, currentHardware: changed, want: true},
		{name: "entry disappeared then returned", initialFound: true, cacheEntryDisappeared: true, currentHardware: initial, want: true},
		{name: "still absent", initialFound: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, evidenceErr, changed := windowsNDPEntryEvidenceResult(initial, test.initialFound, test.cacheEntryDisappeared, test.currentHardware)
			if changed != test.want {
				t.Fatalf("windowsNDPEntryEvidenceResult() changed = %t, want %t", changed, test.want)
			}
			if !changed {
				if evidenceErr != nil {
					t.Fatalf("windowsNDPEntryEvidenceResult() error = %v, want nil", evidenceErr)
				}
				return
			}
			if !errors.Is(evidenceErr, errNDPNeighborEvidenceUncorrelated) {
				t.Fatalf("windowsNDPEntryEvidenceResult() error = %v, want uncorrelated neighbor evidence", evidenceErr)
			}
			if result.Hardware.String() != test.currentHardware.String() || result.RTT != 0 || result.CacheEntry {
				t.Errorf("changed neighbor result = %+v, want MAC only without RTT/cache", result)
			}
			if outcome, probeErr := ndpProbeFailure(evidenceErr); outcome != "neighbor evidence unconfirmed" || probeErr != nil {
				t.Errorf("ndpProbeFailure() = (%q, %v), want unconfirmed evidence", outcome, probeErr)
			}
		})
	}
}

func TestWindowsObserveNeighborTransitions(t *testing.T) {
	initial := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	changed := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x66}
	target := netip.MustParseAddr("fe80::2")
	for _, test := range []struct {
		name             string
		ctx              context.Context
		initialHardware  net.HardwareAddr
		initialFound     bool
		neighborHardware net.HardwareAddr
		neighborFound    bool
		cachedHardware   net.HardwareAddr
		cachedFound      bool
		wantHardware     net.HardwareAddr
		wantCache        bool
		wantError        error
	}{
		{name: "new neighbor is unconfirmed", neighborHardware: initial, neighborFound: true, wantHardware: initial, wantError: errNDPNeighborEvidenceUncorrelated},
		{name: "changed neighbor is unconfirmed", initialHardware: initial, initialFound: true, neighborHardware: changed, neighborFound: true, wantHardware: changed, wantError: errNDPNeighborEvidenceUncorrelated},
		{name: "changed cache-only entry is unconfirmed", initialHardware: initial, initialFound: true, cachedHardware: changed, cachedFound: true, wantHardware: changed, wantError: errNDPNeighborEvidenceUncorrelated},
		{name: "unchanged pre-existing entry is cache at timeout", initialHardware: initial, initialFound: true, cachedHardware: initial, cachedFound: true, wantHardware: initial, wantCache: true, wantError: os.ErrDeadlineExceeded},
		{name: "absent entry times out without cache", wantError: os.ErrDeadlineExceeded},
		{name: "canceled probe remains canceled", ctx: canceledWindowsProbeContext(), wantError: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := test.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			lookup := func(hardware net.HardwareAddr, found bool) windowsNeighborLookup {
				return func(gotTarget netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
					if gotTarget != target || interfaceIndex != 7 {
						t.Fatalf("neighbor lookup target = %s on interface %d, want %s on interface 7", gotTarget, interfaceIndex, target)
					}
					return hardware, found, nil
				}
			}
			result, err := windowsObserveNeighbor(ctx, time.Now(), 0, target, 7, true, test.initialHardware, test.initialFound,
				lookup(test.neighborHardware, test.neighborFound), lookup(test.cachedHardware, test.cachedFound))
			if !errors.Is(err, test.wantError) {
				t.Fatalf("windowsObserveNeighbor() error = %v, want %v", err, test.wantError)
			}
			if result.Hardware.String() != test.wantHardware.String() || result.CacheEntry != test.wantCache || result.RTT != 0 {
				t.Errorf("windowsObserveNeighbor() result = %+v, want hardware %s, cache=%t, zero RTT", result, test.wantHardware, test.wantCache)
			}
		})
	}
}

func TestWindowsObserveNeighborPollsForNewEvidence(t *testing.T) {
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
	lookupCachedNeighbor := func(netip.Addr, int) (net.HardwareAddr, bool, error) {
		return nil, false, nil
	}

	result, err := windowsObserveNeighbor(context.Background(), time.Now(), time.Second, target, 7, true, nil, false, lookupNeighbor, lookupCachedNeighbor)
	if !errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
		t.Fatalf("windowsObserveNeighbor() error = %v, want uncorrelated neighbor evidence", err)
	}
	if lookupCount != 2 {
		t.Fatalf("neighbor lookup count = %d, want 2 polls", lookupCount)
	}
	if result.Hardware.String() != hardware.String() || result.RTT != 0 || result.CacheEntry {
		t.Fatalf("windowsObserveNeighbor() result = %+v, want unconfirmed MAC without RTT/cache", result)
	}
}

func TestWindowsObserveNeighborPropagatesLookupErrors(t *testing.T) {
	target := netip.MustParseAddr("fe80::2")
	lookupErr := errors.New("neighbor lookup failed")
	for _, test := range []struct {
		name             string
		lookupNeighbor   windowsNeighborLookup
		lookupCacheEntry windowsNeighborLookup
	}{
		{
			name: "neighbor lookup",
			lookupNeighbor: func(netip.Addr, int) (net.HardwareAddr, bool, error) {
				return nil, false, lookupErr
			},
			lookupCacheEntry: func(netip.Addr, int) (net.HardwareAddr, bool, error) {
				return nil, false, nil
			},
		},
		{
			name: "cache lookup",
			lookupNeighbor: func(netip.Addr, int) (net.HardwareAddr, bool, error) {
				return nil, false, nil
			},
			lookupCacheEntry: func(netip.Addr, int) (net.HardwareAddr, bool, error) {
				return nil, false, lookupErr
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := windowsObserveNeighbor(context.Background(), time.Now(), 0, target, 7, true, nil, false, test.lookupNeighbor, test.lookupCacheEntry)
			if !errors.Is(err, lookupErr) {
				t.Fatalf("windowsObserveNeighbor() error = %v, want lookup error", err)
			}
			if len(result.Hardware) != 0 || result.RTT != 0 || result.CacheEntry {
				t.Fatalf("windowsObserveNeighbor() result = %+v, want empty result", result)
			}
		})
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
