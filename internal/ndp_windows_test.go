// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"net"
	"testing"
)

func TestWindowsNDPMessageSizeIsKnown(t *testing.T) {
	iface := &net.Interface{HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	size, known := ndpMessageSize(iface)
	if !known || size <= 0 {
		t.Fatalf("ndpMessageSize() = (%d, %t), want a known positive size", size, known)
	}
}
