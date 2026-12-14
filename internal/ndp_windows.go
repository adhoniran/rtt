// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"net/netip"

	"github.com/mdlayher/ndp"
)

func lookupNDPNeighborCache(interfaceIndex int, target netip.Addr) (ndpNeighborCacheEntry, bool) {
	entry, found, err := windowsNDPNeighborCacheEntry(target, interfaceIndex)
	return entry, err == nil && found && len(entry.Hardware) > 0
}

// The Windows implementation in x/net/ipv6 does not support receiving control messages.
func configureNDPReceiveMetadata(*ndp.Conn) error {
	return nil
}

func ndpReceiveMetadataAvailable() bool {
	return false
}
