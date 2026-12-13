// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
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
			result, changed := windowsNDPEntryChangeResult(initial, test.initialFound, test.cacheEntryDisappeared, test.currentHardware)
			if changed != test.want {
				t.Fatalf("windowsNDPEntryChangeResult() changed = %t, want %t", changed, test.want)
			}
			if !changed {
				return
			}
			if result.Hardware.String() != test.currentHardware.String() || result.RTT != 0 || result.CacheEntry {
				t.Errorf("changed neighbor result = %+v, want MAC only without RTT/cache", result)
			}
			if outcome, probeErr := ndpProbeFailure(errNDPNeighborEvidenceUncorrelated); outcome != "neighbor evidence unconfirmed" || probeErr != nil {
				t.Errorf("ndpProbeFailure() = (%q, %v), want unconfirmed evidence", outcome, probeErr)
			}
		})
	}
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
