// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux && !windows

package internal

import (
	"net"
	"net/netip"
	"testing"
)

func TestNativeNDPMessageSizeIsKnown(t *testing.T) {
	iface := &net.Interface{HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	size, known := ndpMessageSize(iface)
	if !known || size <= 0 {
		t.Fatalf("ndpMessageSize() = (%d, %t), want a known positive message size", size, known)
	}
}

func TestOtherPlatformNDPDoesNotClassifyNeighborCache(t *testing.T) {
	entry, found := lookupNDPNeighborCache(1, netip.MustParseAddr("fe80::1"))
	if found || len(entry.Hardware) != 0 || entry.State != 0 {
		t.Fatalf("lookupNDPNeighborCache() = (%+v, %t), want no cache entry", entry, found)
	}
}
