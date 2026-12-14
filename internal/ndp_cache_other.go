// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux && !windows

package internal

import (
	"net/netip"
)

func lookupNDPNeighborCache(int, netip.Addr) (ndpNeighborCacheEntry, bool) {
	return ndpNeighborCacheEntry{}, false
}
