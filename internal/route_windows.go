// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//go:build windows

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsIPSuccess           = 0
	windowsIPRequestTimedOut   = 11010
	windowsIPTTLExpiredTransit = 11013
)

var (
	windowsIPHelper         = windows.NewLazySystemDLL("iphlpapi.dll")
	windowsICMPCreateFile   = windowsIPHelper.NewProc("IcmpCreateFile")
	windowsICMPSendEcho     = windowsIPHelper.NewProc("IcmpSendEcho")
	windowsICMPSendEchoEx   = windowsIPHelper.NewProc("IcmpSendEcho2Ex")
	windowsICMPv6CreateFile = windowsIPHelper.NewProc("Icmp6CreateFile")
	windowsICMPv6SendEcho   = windowsIPHelper.NewProc("Icmp6SendEcho2")
	windowsICMPCloseHandle  = windowsIPHelper.NewProc("IcmpCloseHandle")
)

type windowsIPOptionInformation struct {
	TTL         byte
	TOS         byte
	Flags       byte
	OptionsSize byte
	OptionsData *byte
}

type windowsICMPEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          unsafe.Pointer
	Options       windowsIPOptionInformation
}

type windowsSockaddrInet6 struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Address  [16]byte
	ScopeID  uint32
}

type windowsIPv6AddressEx struct {
	Port     uint16
	FlowInfo uint32
	Address  [16]byte
	ScopeID  uint32
}

type windowsICMPv6EchoReply struct {
	Address       windowsIPv6AddressEx
	Status        uint32
	RoundTripTime uint32
}

func TraceRoute(ctx context.Context, cfg *AppConfig, measureTime bool, reporter RouteReporter) (runErr error) {
	protocol := "ICMP"
	if cfg.IPv6 {
		protocol = "ICMPv6"
	}
	reportRoute(reporter, RouteEvent{Kind: RouteStarted, Target: cfg.Target, MaxHops: cfg.MaxHops, Description: fmt.Sprintf("%s, Windows ICMP API, unprivileged", protocol)})

	destination, err := net.ResolveIPAddr(routeIPNetwork(cfg), cfg.Target)
	if err != nil {
		return fmt.Errorf("resolve traceroute target: %w", err)
	}
	routeTarget, err := resolveRouteDestination(destination, cfg.Interface, cfg.IPv6)
	if err != nil {
		return err
	}
	var sourceIP net.IP
	if routeTarget.Interface != nil {
		sourceIP, err = routeSourceAddress(routeTarget.Interface, routeTarget.IP)
		if err != nil {
			return fmt.Errorf("select source address for traceroute interface %q: %w", routeTarget.Interface.Name, err)
		}
	}

	createFile, sendEcho := windowsICMPCreateFile, windowsICMPSendEcho
	if cfg.IPv6 {
		createFile, sendEcho = windowsICMPv6CreateFile, windowsICMPv6SendEcho
	} else if routeTarget.Interface != nil {
		sendEcho = windowsICMPSendEchoEx
	}
	if err := createFile.Find(); err != nil {
		return fmt.Errorf("Windows ICMP API is unavailable: %w", err)
	}
	if err := sendEcho.Find(); err != nil {
		return fmt.Errorf("Windows ICMP API is unavailable: %w", err)
	}
	if err := windowsICMPCloseHandle.Find(); err != nil {
		return fmt.Errorf("Windows ICMP API is unavailable: %w", err)
	}

	handle, _, callErr := createFile.Call()
	if handle == 0 || handle == ^uintptr(0) {
		return fmt.Errorf("create Windows ICMP handle failed: %v", callErr)
	}
	defer func() {
		if result, _, err := windowsICMPCloseHandle.Call(handle); result == 0 {
			if err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("close Windows ICMP handle: %w", err))
			} else {
				runErr = errors.Join(runErr, errors.New("close Windows ICMP handle failed"))
			}
		}
	}()

	timeout := time.Duration(cfg.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		if ctx.Err() != nil {
			reportRoute(reporter, RouteEvent{Kind: RouteCancelled})
			return nil
		}

		results, err := runRouteProbes(ctx, func(int) (net.IP, bool, error) {
			if cfg.IPv6 {
				return probeWindowsRouteHopIPv6WithDestination(handle, routeTarget, sourceIP, ttl, timeout)
			}
			return probeWindowsRouteHopWithSource(handle, routeTarget.IP, sourceIP, ttl, timeout)
		})
		if err != nil {
			if ctx.Err() != nil {
				reportRoute(reporter, RouteEvent{Kind: RouteCancelled})
				return nil
			}
			return fmt.Errorf("run traceroute hop %d: %w", ttl, err)
		}
		reportRoute(reporter, RouteEvent{Kind: RouteHop, Target: cfg.Target, Hop: ttl, Probes: routeEventProbes(results), MeasureTime: measureTime})

		reached := false
		for _, result := range results {
			reached = reached || result.reached
		}
		if reached {
			reportRoute(reporter, RouteEvent{Kind: RouteReached})
			return nil
		}
	}
	return nil
}

func probeWindowsRouteHopIPv6(handle uintptr, destination net.IP, hopLimit int, timeout time.Duration) (net.IP, bool, error) {
	return probeWindowsRouteHopIPv6WithDestination(handle, routeDestination{IP: destination}, nil, hopLimit, timeout)
}

func probeWindowsRouteHopIPv6WithDestination(handle uintptr, destination routeDestination, sourceIP net.IP, hopLimit int, timeout time.Duration) (net.IP, bool, error) {
	destinationBytes := destination.IP.To16()
	if destinationBytes == nil || destination.IP.To4() != nil {
		return nil, false, fmt.Errorf("Windows ICMPv6 traceroute requires an IPv6 destination")
	}
	if hopLimit < 1 || hopLimit > 255 {
		return nil, false, fmt.Errorf("invalid IPv6 hop limit %d", hopLimit)
	}

	sourceAddress, destinationAddress, err := windowsRouteIPv6Addresses(destination, sourceIP)
	if err != nil {
		return nil, false, err
	}
	options := windowsIPOptionInformation{TTL: byte(hopLimit)}
	request := []byte("rtt-traceroute")
	replySize := int(unsafe.Sizeof(windowsICMPv6EchoReply{})) + len(request) + 64
	reply := make([]byte, replySize)
	timeoutMS := uint64(timeout / time.Millisecond)
	if timeoutMS == 0 {
		timeoutMS = 1
	}
	if timeoutMS > uint64(^uint32(0)) {
		timeoutMS = uint64(^uint32(0))
	}

	count, _, callErr := windowsICMPv6SendEcho.Call(
		handle,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&sourceAddress)),
		uintptr(unsafe.Pointer(&destinationAddress)),
		uintptr(unsafe.Pointer(&request[0])),
		uintptr(len(request)),
		uintptr(unsafe.Pointer(&options)),
		uintptr(unsafe.Pointer(&reply[0])),
		uintptr(replySize),
		uintptr(timeoutMS),
	)
	runtime.KeepAlive(sourceAddress)
	runtime.KeepAlive(destinationAddress)
	runtime.KeepAlive(options)
	runtime.KeepAlive(request)
	runtime.KeepAlive(reply)
	if count == 0 {
		if callErr == windows.Errno(windowsIPRequestTimedOut) || callErr == windows.ERROR_TIMEOUT || callErr == windows.ERROR_SUCCESS {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("Windows ICMPv6 probe failed: %w", callErr)
	}

	echoReply := (*windowsICMPv6EchoReply)(unsafe.Pointer(&reply[0]))
	hopIP := net.IP(append([]byte(nil), echoReply.Address.Address[:]...))
	switch echoReply.Status {
	case windowsIPSuccess:
		return hopIP, true, nil
	case windowsIPTTLExpiredTransit:
		return hopIP, false, nil
	case windowsIPRequestTimedOut:
		return nil, false, nil
	default:
		return hopIP, false, fmt.Errorf("Windows ICMPv6 response status %d", echoReply.Status)
	}
}

func probeWindowsRouteHop(handle uintptr, destination net.IP, ttl int, timeout time.Duration) (net.IP, bool, error) {
	return probeWindowsRouteHopWithSource(handle, destination, nil, ttl, timeout)
}

func probeWindowsRouteHopWithSource(handle uintptr, destination, sourceIP net.IP, ttl int, timeout time.Duration) (net.IP, bool, error) {
	destinationBytes := destination.To4()
	if destinationBytes == nil {
		return nil, false, fmt.Errorf("Windows ICMP traceroute requires an IPv4 destination")
	}
	if ttl < 1 || ttl > 255 {
		return nil, false, fmt.Errorf("invalid IPv4 hop limit %d", ttl)
	}

	options := windowsIPOptionInformation{TTL: byte(ttl)}
	request := []byte("rtt-traceroute")
	replySize := int(unsafe.Sizeof(windowsICMPEchoReply{})) + len(request) + 8
	reply := make([]byte, replySize)
	timeoutMS := uint64(timeout / time.Millisecond)
	if timeoutMS == 0 {
		timeoutMS = 1
	}
	if timeoutMS > uint64(^uint32(0)) {
		timeoutMS = uint64(^uint32(0))
	}

	destinationAddress := binary.LittleEndian.Uint32(destinationBytes)
	var count uintptr
	var callErr error
	if sourceIP != nil {
		sourceAddress, err := windowsRouteIPv4Address(sourceIP)
		if err != nil {
			return nil, false, err
		}
		count, _, callErr = windowsICMPSendEchoEx.Call(
			handle,
			0,
			0,
			0,
			uintptr(sourceAddress),
			uintptr(destinationAddress),
			uintptr(unsafe.Pointer(&request[0])),
			uintptr(len(request)),
			uintptr(unsafe.Pointer(&options)),
			uintptr(unsafe.Pointer(&reply[0])),
			uintptr(replySize),
			uintptr(timeoutMS),
		)
	} else {
		count, _, callErr = windowsICMPSendEcho.Call(
			handle,
			uintptr(destinationAddress),
			uintptr(unsafe.Pointer(&request[0])),
			uintptr(len(request)),
			uintptr(unsafe.Pointer(&options)),
			uintptr(unsafe.Pointer(&reply[0])),
			uintptr(replySize),
			uintptr(timeoutMS),
		)
	}
	runtime.KeepAlive(request)
	runtime.KeepAlive(options)
	runtime.KeepAlive(reply)
	if count == 0 {
		if callErr == windows.Errno(windowsIPRequestTimedOut) || callErr == windows.ERROR_TIMEOUT || callErr == windows.ERROR_SUCCESS {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("Windows ICMP probe failed: %w", callErr)
	}

	echoReply := (*windowsICMPEchoReply)(unsafe.Pointer(&reply[0]))
	hopIPBytes := make([]byte, net.IPv4len)
	binary.LittleEndian.PutUint32(hopIPBytes, echoReply.Address)
	hopIP := net.IP(hopIPBytes)
	switch echoReply.Status {
	case windowsIPSuccess:
		return hopIP, true, nil
	case windowsIPTTLExpiredTransit:
		return hopIP, false, nil
	case windowsIPRequestTimedOut:
		return nil, false, nil
	default:
		return hopIP, false, fmt.Errorf("Windows ICMP response status %d", echoReply.Status)
	}
}

func windowsRouteIPv4Address(ip net.IP) (uint32, error) {
	address := ip.To4()
	if address == nil {
		return 0, fmt.Errorf("Windows ICMPv4 traceroute requires an IPv4 source address")
	}
	return binary.LittleEndian.Uint32(address), nil
}

func windowsRouteIPv6Addresses(destination routeDestination, sourceIP net.IP) (windowsSockaddrInet6, windowsSockaddrInet6, error) {
	destinationBytes := destination.IP.To16()
	if destinationBytes == nil || destination.IP.To4() != nil {
		return windowsSockaddrInet6{}, windowsSockaddrInet6{}, fmt.Errorf("Windows ICMPv6 traceroute requires an IPv6 destination")
	}
	sourceAddress := windowsSockaddrInet6{Family: windows.AF_INET6}
	destinationAddress := windowsSockaddrInet6{Family: windows.AF_INET6}
	copy(destinationAddress.Address[:], destinationBytes)
	if destination.Zone != "" {
		if destination.Interface == nil {
			return windowsSockaddrInet6{}, windowsSockaddrInet6{}, fmt.Errorf("IPv6 destination zone %q has no resolved interface", destination.Zone)
		}
		destinationAddress.ScopeID = uint32(destination.Interface.Index)
	}
	if sourceIP != nil {
		sourceBytes := sourceIP.To16()
		if sourceBytes == nil || sourceIP.To4() != nil {
			return windowsSockaddrInet6{}, windowsSockaddrInet6{}, fmt.Errorf("Windows ICMPv6 traceroute requires an IPv6 source address")
		}
		copy(sourceAddress.Address[:], sourceBytes)
		if sourceIP.IsLinkLocalUnicast() {
			if destination.Interface == nil {
				return windowsSockaddrInet6{}, windowsSockaddrInet6{}, fmt.Errorf("IPv6 link-local source has no selected interface")
			}
			sourceAddress.ScopeID = uint32(destination.Interface.Index)
		}
	}
	return sourceAddress, destinationAddress, nil
}
