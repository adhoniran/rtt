// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsAFInet                  = 2
	windowsAFInet6                 = 23
	windowsNeighborNotFound        = 1168
	windowsNeighborProbe           = 2
	windowsNeighborDelay           = 3
	windowsNeighborStale           = 4
	windowsNeighborReachable       = 5
	windowsNeighborPermanent       = 6
	windowsNeighborPhysicalAddrMax = 32
)

// mibIPNetRow2 matches the Windows MIB_IPNET_ROW2 layout from netioapi.h.
type mibIPNetRow2 struct {
	address               [28]byte
	interfaceIndex        uint32
	interfaceLUID         uint64
	physicalAddress       [windowsNeighborPhysicalAddrMax]byte
	physicalAddressLength uint32
	state                 uint32
	flags                 uint8
	_                     [3]byte
	reachabilityTime      uint32
}

var getIPNetEntry2Proc = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpNetEntry2")

func windowsProbeNeighbor(ctx context.Context, iface *net.Interface, localIP, target netip.Addr, timeout time.Duration) (hardware net.HardwareAddr, rtt time.Duration, err error) {
	started := time.Now()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	localIP = localIP.Unmap()
	target = target.WithZone("").Unmap()
	network := "udp4"
	localZone := ""
	remoteZone := ""
	if target.Is6() {
		network = "udp6"
		if localIP.IsLinkLocalUnicast() {
			localZone = iface.Name
		}
		if target.IsLinkLocalUnicast() {
			remoteZone = iface.Name
		}
	}
	connection, err := net.DialUDP(network, &net.UDPAddr{IP: net.IP(localIP.AsSlice()), Zone: localZone}, &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: 9,
		Zone: remoteZone,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("open kernel-managed neighbor probe: %w", err)
	}
	defer func() {
		if closeErr := connection.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close kernel-managed neighbor probe: %w", closeErr))
		}
	}()
	if _, err := writeWithContext(ctx, connection, []byte{0}, timeout); err != nil {
		return nil, 0, fmt.Errorf("send kernel-managed neighbor probe: %w", err)
	}

	return windowsObserveNeighbor(ctx, started, timeout, target, iface.Index, windowsNeighborAddress)
}

type windowsNeighborLookup func(netip.Addr, int) (net.HardwareAddr, bool, error)

func windowsObserveNeighbor(ctx context.Context, started time.Time, timeout time.Duration, target netip.Addr, interfaceIndex int, lookupNeighbor windowsNeighborLookup) (net.HardwareAddr, time.Duration, error) {
	return windowsObserveNeighborWithClock(ctx, started, timeout, target, interfaceIndex, time.Now, lookupNeighbor)
}

func windowsObserveNeighborWithClock(ctx context.Context, started time.Time, timeout time.Duration, target netip.Addr, interfaceIndex int, now func() time.Time, lookupNeighbor windowsNeighborLookup) (net.HardwareAddr, time.Duration, error) {
	deadline := now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		hardware, found, err := lookupNeighbor(target, interfaceIndex)
		if err != nil {
			return nil, 0, err
		}
		if found {
			return hardware, now().Sub(started), nil
		}
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return nil, 0, os.ErrDeadlineExceeded
		}
		wait := 20 * time.Millisecond
		if remaining < wait {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return nil, 0, ctx.Err()
		case <-timer.C:
		}
	}
}

func windowsNeighborAddress(target netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
	return windowsNeighborAddressWithCacheState(target, interfaceIndex, false)
}

func windowsNeighborAddressWithCacheState(target netip.Addr, interfaceIndex int, includeCachedStates bool) (net.HardwareAddr, bool, error) {
	entry, found, err := windowsNeighborEntryWithCacheState(target, interfaceIndex, includeCachedStates)
	return entry.Hardware, found, err
}

func windowsNDPNeighborCacheEntry(target netip.Addr, interfaceIndex int) (ndpNeighborCacheEntry, bool, error) {
	return windowsNeighborEntryWithCacheState(target, interfaceIndex, true)
}

func windowsNeighborEntryWithCacheState(target netip.Addr, interfaceIndex int, includeCachedStates bool) (ndpNeighborCacheEntry, bool, error) {
	row, err := makeWindowsNeighborRow(target, interfaceIndex)
	if err != nil {
		return ndpNeighborCacheEntry{}, false, err
	}
	if err := getIPNetEntry2Proc.Find(); err != nil {
		return ndpNeighborCacheEntry{}, false, fmt.Errorf("find GetIpNetEntry2: %w", err)
	}
	status, _, _ := getIPNetEntry2Proc.Call(uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if status == windowsNeighborNotFound {
		return ndpNeighborCacheEntry{}, false, nil
	}
	if status != 0 {
		return ndpNeighborCacheEntry{}, false, fmt.Errorf("GetIpNetEntry2 returned Windows error %d", status)
	}
	return windowsNeighborEntryFromRow(row, includeCachedStates)
}

func windowsNeighborEntryFromRow(row mibIPNetRow2, includeCachedStates bool) (ndpNeighborCacheEntry, bool, error) {
	if includeCachedStates && !windowsNeighborStateHasCachedAddress(row.state) {
		return ndpNeighborCacheEntry{}, false, nil
	}
	if !includeCachedStates && row.state != windowsNeighborReachable && row.state != windowsNeighborPermanent {
		return ndpNeighborCacheEntry{}, false, nil
	}
	length := int(row.physicalAddressLength)
	if length == 0 {
		return ndpNeighborCacheEntry{}, false, nil
	}
	if length > len(row.physicalAddress) {
		return ndpNeighborCacheEntry{}, false, fmt.Errorf("GetIpNetEntry2 returned invalid physical address length %d", length)
	}
	return ndpNeighborCacheEntry{
		Hardware: append(net.HardwareAddr(nil), row.physicalAddress[:length]...),
		State:    row.state,
	}, true, nil
}

func windowsNeighborStateHasCachedAddress(state uint32) bool {
	switch state {
	case windowsNeighborProbe, windowsNeighborDelay, windowsNeighborStale, windowsNeighborReachable, windowsNeighborPermanent:
		return true
	default:
		return false
	}
}

func makeWindowsNeighborRow(target netip.Addr, interfaceIndex int) (mibIPNetRow2, error) {
	row := mibIPNetRow2{interfaceIndex: uint32(interfaceIndex)}
	target = target.WithZone("").Unmap()
	if target.Is4() {
		binary.LittleEndian.PutUint16(row.address[:2], windowsAFInet)
		address := target.As4()
		copy(row.address[4:8], address[:])
	} else if target.Is6() && !target.Is4In6() {
		binary.LittleEndian.PutUint16(row.address[:2], windowsAFInet6)
		address := target.As16()
		copy(row.address[8:24], address[:])
		if target.IsLinkLocalUnicast() {
			binary.LittleEndian.PutUint32(row.address[24:28], uint32(interfaceIndex))
		}
	} else {
		return mibIPNetRow2{}, fmt.Errorf("unsupported neighbor address %s", target)
	}
	return row, nil
}
