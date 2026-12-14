// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"net/netip"
)

func lookupNDPNeighborCache(interfaceIndex int, target netip.Addr) (ndpNeighborCacheEntry, bool) {
	entry, found, err := windowsNDPNeighborCacheEntry(target, interfaceIndex)
	return entry, err == nil && found && len(entry.Hardware) > 0
}
