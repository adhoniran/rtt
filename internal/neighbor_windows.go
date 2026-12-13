// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build windows

package internal

import (
	"bytes"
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
	result, err := windowsProbeNeighborWithCacheInfo(ctx, iface, localIP, target, timeout, false)
	return result.Hardware, result.RTT, err
}

func windowsProbeNDPNeighbor(ctx context.Context, iface *net.Interface, localIP, target netip.Addr, timeout time.Duration) (ndpProbeResult, error) {
	return windowsProbeNeighborWithCacheInfo(ctx, iface, localIP, target, timeout, true)
}

func windowsProbeNeighborWithCacheInfo(ctx context.Context, iface *net.Interface, localIP, target netip.Addr, timeout time.Duration, identifyCachedEntry bool) (result ndpProbeResult, err error) {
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
	var initialHardware net.HardwareAddr
	var initialFound bool
	lookupCachedNeighbor := windowsNDPNeighborCacheAddress
	if identifyCachedEntry {
		initialHardware, initialFound, err = lookupCachedNeighbor(target, iface.Index)
		if err != nil {
			return result, err
		}
	}
	connection, err := net.DialUDP(network, &net.UDPAddr{IP: net.IP(localIP.AsSlice()), Zone: localZone}, &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: 9,
		Zone: remoteZone,
	})
	if err != nil {
		return result, fmt.Errorf("open kernel-managed neighbor probe: %w", err)
	}
	defer func() {
		if closeErr := connection.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close kernel-managed neighbor probe: %w", closeErr))
		}
	}()
	if _, err := writeWithContext(ctx, connection, []byte{0}, timeout); err != nil {
		return result, fmt.Errorf("send kernel-managed neighbor probe: %w", err)
	}

	return windowsObserveNeighbor(ctx, started, timeout, target, iface.Index, identifyCachedEntry, initialHardware, initialFound, windowsNeighborAddress, lookupCachedNeighbor)
}

type windowsNeighborLookup func(netip.Addr, int) (net.HardwareAddr, bool, error)

func windowsObserveNeighbor(ctx context.Context, started time.Time, timeout time.Duration, target netip.Addr, interfaceIndex int, identifyCachedEntry bool, initialHardware net.HardwareAddr, initialFound bool, lookupNeighbor, lookupCachedNeighbor windowsNeighborLookup) (ndpProbeResult, error) {
	deadline := time.Now().Add(timeout)
	cachedEntryPresent := initialFound
	cachedHardware := initialHardware
	cacheEntryDisappeared := false
	for {
		if err := ctx.Err(); err != nil {
			return ndpProbeResult{}, err
		}
		hardware, found, err := lookupNeighbor(target, interfaceIndex)
		if err != nil {
			return ndpProbeResult{}, err
		}
		if found {
			if !identifyCachedEntry {
				return ndpProbeResult{Hardware: hardware, RTT: time.Since(started)}, nil
			}
			if result, changed := windowsNDPEntryChangeResult(initialHardware, initialFound, cacheEntryDisappeared, hardware); changed {
				return result, errNDPNeighborEvidenceUncorrelated
			}
		}
		if identifyCachedEntry {
			previouslyCached := cachedEntryPresent
			cachedHardware, cachedEntryPresent, err = lookupCachedNeighbor(target, interfaceIndex)
			if err != nil {
				return ndpProbeResult{}, err
			}
			if !cachedEntryPresent && (initialFound || previouslyCached) {
				cacheEntryDisappeared = true
			}
			if result, evidenceErr, changed := windowsNDPEntryEvidenceResult(initialHardware, initialFound, cacheEntryDisappeared, cachedHardware); changed {
				return result, evidenceErr
			}
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if identifyCachedEntry && cachedEntryPresent {
				return ndpProbeResult{Hardware: cachedHardware, CacheEntry: true}, os.ErrDeadlineExceeded
			}
			return ndpProbeResult{}, os.ErrDeadlineExceeded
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
			return ndpProbeResult{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func windowsNDPEntryChangeResult(initialHardware net.HardwareAddr, initialFound, cacheEntryDisappeared bool, currentHardware net.HardwareAddr) (ndpProbeResult, bool) {
	if len(currentHardware) == 0 || (initialFound && !cacheEntryDisappeared && bytes.Equal(currentHardware, initialHardware)) {
		return ndpProbeResult{}, false
	}
	return ndpProbeResult{Hardware: append(net.HardwareAddr(nil), currentHardware...)}, true
}

func windowsNDPEntryEvidenceResult(initialHardware net.HardwareAddr, initialFound, cacheEntryDisappeared bool, currentHardware net.HardwareAddr) (ndpProbeResult, error, bool) {
	result, changed := windowsNDPEntryChangeResult(initialHardware, initialFound, cacheEntryDisappeared, currentHardware)
	if !changed {
		return ndpProbeResult{}, nil, false
	}
	return result, errNDPNeighborEvidenceUncorrelated, true
}

func windowsNeighborAddress(target netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
	return windowsNeighborAddressWithCacheState(target, interfaceIndex, false)
}

func windowsNDPNeighborCacheAddress(target netip.Addr, interfaceIndex int) (net.HardwareAddr, bool, error) {
	return windowsNeighborAddressWithCacheState(target, interfaceIndex, true)
}

func windowsNeighborAddressWithCacheState(target netip.Addr, interfaceIndex int, includeCachedStates bool) (net.HardwareAddr, bool, error) {
	row, err := makeWindowsNeighborRow(target, interfaceIndex)
	if err != nil {
		return nil, false, err
	}
	if err := getIPNetEntry2Proc.Find(); err != nil {
		return nil, false, fmt.Errorf("find GetIpNetEntry2: %w", err)
	}
	status, _, _ := getIPNetEntry2Proc.Call(uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if status == windowsNeighborNotFound {
		return nil, false, nil
	}
	if status != 0 {
		return nil, false, fmt.Errorf("GetIpNetEntry2 returned Windows error %d", status)
	}
	if includeCachedStates && !windowsNeighborStateHasCachedAddress(row.state) {
		return nil, false, nil
	}
	if !includeCachedStates && row.state != windowsNeighborReachable && row.state != windowsNeighborPermanent {
		return nil, false, nil
	}
	length := int(row.physicalAddressLength)
	if length == 0 {
		return nil, false, nil
	}
	if length > len(row.physicalAddress) {
		return nil, false, fmt.Errorf("GetIpNetEntry2 returned invalid physical address length %d", length)
	}
	return append(net.HardwareAddr(nil), row.physicalAddress[:length]...), true, nil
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
