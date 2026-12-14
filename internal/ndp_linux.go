// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	linuxNDPNetlinkHeaderSize     = 16
	linuxNDPNeighborSize          = 12
	linuxNDPAttributeHeader       = 4
	linuxNDADestination           = 1
	linuxNDALinkLayerAddress      = 2
	linuxUsableNeighborStates     = unix.NUD_REACHABLE | unix.NUD_PERMANENT | unix.NUD_NOARP
	linuxCachedNeighborStates     = linuxUsableNeighborStates | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE
	linuxNDPNeighborLookupTimeout = 100 * time.Millisecond
)

func lookupNDPNeighborCache(interfaceIndex int, target netip.Addr) (ndpNeighborCacheEntry, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), linuxNDPNeighborLookupTimeout)
	defer cancel()
	entry, err := linuxNDPNeighborCacheEntry(ctx, interfaceIndex, target.WithZone(""))
	return entry, err == nil && len(entry.Hardware) > 0
}

func linuxARPNeighborAddress(ctx context.Context, interfaceIndex int, target netip.Addr) (net.HardwareAddr, error) {
	return linuxNeighborAddress(ctx, unix.AF_INET, interfaceIndex, target)
}

func linuxNeighborAddress(ctx context.Context, family uint8, interfaceIndex int, target netip.Addr) (hardware net.HardwareAddr, err error) {
	return linuxNeighborAddressWithStates(ctx, family, interfaceIndex, target, linuxUsableNeighborStates)
}

func linuxNeighborAddressWithStates(ctx context.Context, family uint8, interfaceIndex int, target netip.Addr, acceptedStates uint16) (net.HardwareAddr, error) {
	entry, err := linuxNeighborEntryWithStates(ctx, family, interfaceIndex, target, acceptedStates)
	return entry.Hardware, err
}

func linuxNDPNeighborCacheEntry(ctx context.Context, interfaceIndex int, target netip.Addr) (ndpNeighborCacheEntry, error) {
	return linuxNeighborEntryWithStates(ctx, unix.AF_INET6, interfaceIndex, target, linuxCachedNeighborStates)
}

func linuxNeighborEntryWithStates(ctx context.Context, family uint8, interfaceIndex int, target netip.Addr, acceptedStates uint16) (neighbor ndpNeighborCacheEntry, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return ndpNeighborCacheEntry{}, fmt.Errorf("open route netlink socket: %w", err)
	}
	defer func() {
		if closeErr := unix.Close(fd); closeErr != nil && err == nil {
			err = fmt.Errorf("close route netlink socket: %w", closeErr)
		}
	}()
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}); err != nil {
		return ndpNeighborCacheEntry{}, fmt.Errorf("set neighbor receive timeout: %w", err)
	}

	request := make([]byte, linuxNDPNetlinkHeaderSize+linuxNDPNeighborSize)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	request[linuxNDPNetlinkHeaderSize] = family
	binary.NativeEndian.PutUint32(request[linuxNDPNetlinkHeaderSize+4:linuxNDPNetlinkHeaderSize+8], uint32(interfaceIndex))
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return ndpNeighborCacheEntry{}, fmt.Errorf("request neighbors: %w", err)
	}

	buffer := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return ndpNeighborCacheEntry{}, err
		}
		count, _, err := unix.Recvfrom(fd, buffer, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return ndpNeighborCacheEntry{}, fmt.Errorf("receive neighbors: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:count])
		if err != nil {
			return ndpNeighborCacheEntry{}, fmt.Errorf("parse neighbor response: %w", err)
		}
		for _, message := range messages {
			switch message.Header.Type {
			case unix.NLMSG_DONE:
				return ndpNeighborCacheEntry{}, nil
			case unix.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return ndpNeighborCacheEntry{}, fmt.Errorf("invalid netlink error response")
				}
				code := int32(binary.NativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return ndpNeighborCacheEntry{}, unix.Errno(-code)
				}
			case unix.RTM_NEWNEIGH:
				entry, matched, err := parseLinuxNeighborEntryWithStates(message, interfaceIndex, target, family, acceptedStates)
				if err != nil {
					return ndpNeighborCacheEntry{}, err
				}
				if matched {
					return entry, nil
				}
			}
		}
	}
}

func parseLinuxNeighbor(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr, family uint8) (net.HardwareAddr, bool, error) {
	return parseLinuxNeighborWithStates(message, interfaceIndex, target, family, linuxUsableNeighborStates)
}

func parseLinuxNeighborWithStates(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr, family uint8, acceptedStates uint16) (net.HardwareAddr, bool, error) {
	entry, matched, err := parseLinuxNeighborEntryWithStates(message, interfaceIndex, target, family, acceptedStates)
	return entry.Hardware, matched, err
}

func parseLinuxNeighborEntryWithStates(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr, family uint8, acceptedStates uint16) (ndpNeighborCacheEntry, bool, error) {
	data := message.Data
	if len(data) < linuxNDPNeighborSize {
		return ndpNeighborCacheEntry{}, false, fmt.Errorf("invalid neighbor message length %d", len(data))
	}
	if data[0] != family || int32(binary.NativeEndian.Uint32(data[4:8])) != int32(interfaceIndex) {
		return ndpNeighborCacheEntry{}, false, nil
	}
	state := binary.NativeEndian.Uint16(data[8:10])
	if state&acceptedStates == 0 {
		return ndpNeighborCacheEntry{}, false, nil
	}

	var destination netip.Addr
	var hardware net.HardwareAddr
	for offset := linuxNDPNeighborSize; offset < len(data); {
		if len(data)-offset < linuxNDPAttributeHeader {
			return ndpNeighborCacheEntry{}, false, fmt.Errorf("truncated IPv6 neighbor attribute")
		}
		length := int(binary.NativeEndian.Uint16(data[offset : offset+2]))
		if length < linuxNDPAttributeHeader || length > len(data)-offset {
			return ndpNeighborCacheEntry{}, false, fmt.Errorf("invalid IPv6 neighbor attribute length %d", length)
		}
		attributeType := binary.NativeEndian.Uint16(data[offset+2:offset+4]) & 0x3fff
		value := data[offset+linuxNDPAttributeHeader : offset+length]
		switch attributeType {
		case linuxNDADestination:
			var ok bool
			destination, ok = netip.AddrFromSlice(value)
			if !ok {
				return ndpNeighborCacheEntry{}, false, fmt.Errorf("invalid neighbor destination")
			}
			if family == unix.AF_INET {
				destination = destination.Unmap()
				if !destination.Is4() {
					return ndpNeighborCacheEntry{}, false, fmt.Errorf("invalid IPv4 neighbor destination")
				}
			} else if !destination.Is6() || destination.Is4In6() {
				return ndpNeighborCacheEntry{}, false, fmt.Errorf("invalid IPv6 neighbor destination")
			}
		case linuxNDALinkLayerAddress:
			hardware = append(net.HardwareAddr(nil), value...)
		}
		offset += (length + 3) &^ 3
	}
	if destination == target.WithZone("").Unmap() {
		if len(hardware) == 0 {
			return ndpNeighborCacheEntry{}, false, nil
		}
		return ndpNeighborCacheEntry{Hardware: hardware, State: uint32(state)}, true, nil
	}
	return ndpNeighborCacheEntry{}, false, nil
}
