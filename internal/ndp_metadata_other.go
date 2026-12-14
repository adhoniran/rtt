// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build !windows

package internal

import (
	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

func configureNDPReceiveMetadata(client *ndp.Conn) error {
	return client.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface, true)
}

func ndpReceiveMetadataAvailable() bool {
	return true
}
