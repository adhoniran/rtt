// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"net"
	"net/netip"
	"testing"

	"github.com/mdlayher/ndp"
)

func TestWindowsNDPMessageSizeIsKnown(t *testing.T) {
	iface := &net.Interface{HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	size, known := ndpMessageSize(iface)
	if !known || size <= 0 {
		t.Fatalf("ndpMessageSize() = (%d, %t), want a known positive size", size, known)
	}
}

func TestWindowsNDPDoesNotRequireUnsupportedReceiveMetadata(t *testing.T) {
	if err := configureNDPReceiveMetadata(nil); err != nil {
		t.Fatalf("configureNDPReceiveMetadata() error = %v, want no-op", err)
	}
	if ndpReceiveMetadataAvailable() {
		t.Fatal("Windows unexpectedly reports receive metadata support")
	}

	iface := &net.Interface{Index: 7, HardwareAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	hardware := net.HardwareAddr{6, 7, 8, 9, 10, 11}
	message := &ndp.NeighborAdvertisement{
		Solicited:     true,
		TargetAddress: netip.MustParseAddr("fe80::2"),
		Options: []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Target,
			Addr:      hardware,
		}},
	}
	gotHardware, err, matched := validateNDPAdvertisement(message, nil, netip.MustParseAddr("fe80::2"), netip.MustParseAddr("fe80::2"), iface)
	if !matched || err != nil || gotHardware.String() != hardware.String() {
		t.Fatalf("validateNDPAdvertisement() = (%s, %v, %t), want valid advertisement without receive metadata", gotHardware, err, matched)
	}
}
