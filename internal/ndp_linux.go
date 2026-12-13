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
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	linuxNDPNetlinkHeaderSize = 16
	linuxNDPNeighborSize      = 12
	linuxNDPAttributeHeader   = 4
	linuxNDADestination       = 1
	linuxNDALinkLayerAddress  = 2
	linuxUsableNeighborStates = unix.NUD_REACHABLE | unix.NUD_PERMANENT | unix.NUD_NOARP
	linuxCachedNeighborStates = linuxUsableNeighborStates | unix.NUD_STALE | unix.NUD_DELAY | unix.NUD_PROBE
	linuxNDPNotificationWait  = 100 * time.Millisecond
)

type linuxNDPProber struct {
	iface   *net.Interface
	localIP netip.Addr
}

func newNDPProber(iface *net.Interface, localIP netip.Addr) (ndpProber, netip.Addr, error) {
	return &linuxNDPProber{iface: iface, localIP: localIP}, localIP, nil
}

func ndpMessageSize(*net.Interface) (int, bool) {
	return 0, false
}

func (p *linuxNDPProber) Close() error {
	return nil
}

func (p *linuxNDPProber) Probe(ctx context.Context, target netip.Addr, timeout time.Duration) (result ndpProbeResult, err error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	target = target.WithZone("")
	zone := ""
	if target.IsLinkLocalUnicast() {
		zone = p.iface.Name
	}
	localZone := ""
	if p.localIP.IsLinkLocalUnicast() {
		localZone = p.iface.Name
	}
	connection, err := net.DialUDP("udp6", &net.UDPAddr{IP: net.IP(p.localIP.AsSlice()), Zone: localZone}, &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: 9,
		Zone: zone,
	})
	if err != nil {
		return ndpProbeResult{}, fmt.Errorf("open unprivileged IPv6 probe: %w", err)
	}
	defer func() {
		if closeErr := connection.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close IPv6 probe socket: %w", closeErr))
		}
	}()

	netlinkFD, err := openLinuxNDPNotificationSocket()
	if err != nil {
		return ndpProbeResult{}, fmt.Errorf("listen for IPv6 neighbor updates: %w", err)
	}
	defer func() {
		if closeErr := unix.Close(netlinkFD); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close IPv6 neighbor event socket: %w", closeErr))
		}
	}()

	started := time.Now()
	if err := ctx.Err(); err != nil {
		return ndpProbeResult{}, err
	}
	if _, err := connection.Write([]byte{0}); err != nil {
		return ndpProbeResult{}, fmt.Errorf("send kernel-managed neighbor probe: %w", err)
	}

	deadline := started.Add(timeout)
	hardware, waitErr := waitLinuxNDPNotification(ctx, netlinkFD, p.iface.Index, target, deadline)
	if waitErr != nil {
		if errors.Is(waitErr, errNDPNeighborEvidenceUncorrelated) {
			return uncorrelatedNDPResult(hardware)
		}
		if errors.Is(waitErr, os.ErrDeadlineExceeded) {
			return linuxNDPTimeoutResult(ctx, p.iface.Index, target, waitErr, func(ctx context.Context, interfaceIndex int, target netip.Addr) (net.HardwareAddr, error) {
				return linuxNDPNeighborCacheAddress(ctx, interfaceIndex, target)
			})
		}
		return ndpProbeResult{}, waitErr
	}
	return ndpProbeResult{Hardware: hardware, RTT: time.Since(started)}, nil
}

func linuxNDPTimeoutResult(ctx context.Context, interfaceIndex int, target netip.Addr, timeoutErr error, lookup func(context.Context, int, netip.Addr) (net.HardwareAddr, error)) (ndpProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return ndpProbeResult{}, err
	}
	cacheContext, cancel := context.WithTimeout(ctx, linuxNDPNotificationWait)
	defer cancel()
	hardware, lookupErr := lookup(cacheContext, interfaceIndex, target)
	if ctx.Err() != nil {
		return ndpProbeResult{}, ctx.Err()
	}
	if lookupErr == nil && len(hardware) > 0 {
		return ndpProbeResult{Hardware: hardware, CacheEntry: true}, timeoutErr
	}
	return ndpProbeResult{}, timeoutErr
}

func openLinuxNDPNotificationSocket() (fd int, err error) {
	fd, err = unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, fmt.Errorf("open route netlink socket: %w", err)
	}
	defer func() {
		if err != nil {
			if closeErr := unix.Close(fd); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("close route netlink socket: %w", closeErr))
			}
			fd = -1
		}
	}()

	groups := uint32(1) << (unix.RTNLGRP_NEIGH - 1)
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		return fd, fmt.Errorf("subscribe to neighbor updates: %w", err)
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, linuxNDPReceiveTimeout(linuxNDPNotificationWait)); err != nil {
		return fd, fmt.Errorf("set neighbor update timeout: %w", err)
	}

	buffer := make([]byte, 64*1024)
	for {
		_, _, err = unix.Recvfrom(fd, buffer, unix.MSG_DONTWAIT)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			break
		}
		if err != nil {
			return fd, fmt.Errorf("drain stale neighbor updates: %w", err)
		}
	}
	return fd, nil
}

func waitLinuxNDPNotification(ctx context.Context, fd, interfaceIndex int, target netip.Addr, deadline time.Time) (net.HardwareAddr, error) {
	buffer := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, os.ErrDeadlineExceeded
		}
		wait := min(remaining, linuxNDPNotificationWait)
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, linuxNDPReceiveTimeout(wait)); err != nil {
			return nil, fmt.Errorf("set neighbor update timeout: %w", err)
		}
		count, _, err := unix.Recvfrom(fd, buffer, 0)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("receive neighbor update: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:count])
		if err != nil {
			return nil, fmt.Errorf("parse neighbor update: %w", err)
		}
		for _, message := range messages {
			hardware, _, err := parseLinuxNDPNotification(message, interfaceIndex, target)
			if err != nil {
				if errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
					return hardware, err
				}
				return nil, err
			}
		}
	}
}

func linuxNDPReceiveTimeout(duration time.Duration) *unix.Timeval {
	timeout := unix.NsecToTimeval(duration.Nanoseconds())
	if timeout.Sec == 0 && timeout.Usec == 0 {
		timeout.Usec = 1
	}
	return &timeout
}

func linuxARPNeighborAddress(ctx context.Context, interfaceIndex int, target netip.Addr) (net.HardwareAddr, error) {
	return linuxNeighborAddress(ctx, unix.AF_INET, interfaceIndex, target)
}

func linuxNeighborAddress(ctx context.Context, family uint8, interfaceIndex int, target netip.Addr) (hardware net.HardwareAddr, err error) {
	return linuxNeighborAddressWithStates(ctx, family, interfaceIndex, target, linuxUsableNeighborStates)
}

func linuxNDPNeighborCacheAddress(ctx context.Context, interfaceIndex int, target netip.Addr) (net.HardwareAddr, error) {
	return linuxNeighborAddressWithStates(ctx, unix.AF_INET6, interfaceIndex, target, linuxCachedNeighborStates)
}

func linuxNeighborAddressWithStates(ctx context.Context, family uint8, interfaceIndex int, target netip.Addr, acceptedStates uint16) (hardware net.HardwareAddr, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open route netlink socket: %w", err)
	}
	defer func() {
		if closeErr := unix.Close(fd); closeErr != nil && err == nil {
			err = fmt.Errorf("close route netlink socket: %w", closeErr)
		}
	}()
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100_000}); err != nil {
		return nil, fmt.Errorf("set neighbor receive timeout: %w", err)
	}

	request := make([]byte, linuxNDPNetlinkHeaderSize+linuxNDPNeighborSize)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	request[linuxNDPNetlinkHeaderSize] = family
	binary.NativeEndian.PutUint32(request[linuxNDPNetlinkHeaderSize+4:linuxNDPNetlinkHeaderSize+8], uint32(interfaceIndex))
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("request neighbors: %w", err)
	}

	buffer := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		count, _, err := unix.Recvfrom(fd, buffer, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("receive neighbors: %w", err)
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:count])
		if err != nil {
			return nil, fmt.Errorf("parse neighbor response: %w", err)
		}
		for _, message := range messages {
			switch message.Header.Type {
			case unix.NLMSG_DONE:
				return nil, nil
			case unix.NLMSG_ERROR:
				if len(message.Data) < 4 {
					return nil, fmt.Errorf("invalid netlink error response")
				}
				code := int32(binary.NativeEndian.Uint32(message.Data[:4]))
				if code != 0 {
					return nil, unix.Errno(-code)
				}
			case unix.RTM_NEWNEIGH:
				hardware, matched, err := parseLinuxNeighborWithStates(message, interfaceIndex, target, family, acceptedStates)
				if err != nil {
					return nil, err
				}
				if matched {
					return hardware, nil
				}
			}
		}
	}
}

func parseLinuxNDPNotification(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr) (net.HardwareAddr, bool, error) {
	if message.Header.Type != unix.RTM_NEWNEIGH {
		return nil, false, nil
	}
	if len(message.Data) < linuxNDPNeighborSize {
		return nil, false, fmt.Errorf("invalid neighbor message length %d", len(message.Data))
	}
	if message.Data[0] != unix.AF_INET6 || int32(binary.NativeEndian.Uint32(message.Data[4:8])) != int32(interfaceIndex) {
		return nil, false, nil
	}
	if binary.NativeEndian.Uint16(message.Data[8:10]) != unix.NUD_REACHABLE {
		return nil, false, nil
	}
	hardware, matched, err := parseLinuxNeighbor(message, interfaceIndex, target, unix.AF_INET6)
	if err != nil || !matched {
		return hardware, matched, err
	}
	return hardware, true, errNDPNeighborEvidenceUncorrelated
}

func parseLinuxNeighbor(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr, family uint8) (net.HardwareAddr, bool, error) {
	return parseLinuxNeighborWithStates(message, interfaceIndex, target, family, linuxUsableNeighborStates)
}

func parseLinuxNeighborWithStates(message syscall.NetlinkMessage, interfaceIndex int, target netip.Addr, family uint8, acceptedStates uint16) (net.HardwareAddr, bool, error) {
	data := message.Data
	if len(data) < linuxNDPNeighborSize {
		return nil, false, fmt.Errorf("invalid neighbor message length %d", len(data))
	}
	if data[0] != family || int32(binary.NativeEndian.Uint32(data[4:8])) != int32(interfaceIndex) {
		return nil, false, nil
	}
	state := binary.NativeEndian.Uint16(data[8:10])
	if state&acceptedStates == 0 {
		return nil, false, nil
	}

	var destination netip.Addr
	var hardware net.HardwareAddr
	for offset := linuxNDPNeighborSize; offset < len(data); {
		if len(data)-offset < linuxNDPAttributeHeader {
			return nil, false, fmt.Errorf("truncated IPv6 neighbor attribute")
		}
		length := int(binary.NativeEndian.Uint16(data[offset : offset+2]))
		if length < linuxNDPAttributeHeader || length > len(data)-offset {
			return nil, false, fmt.Errorf("invalid IPv6 neighbor attribute length %d", length)
		}
		attributeType := binary.NativeEndian.Uint16(data[offset+2:offset+4]) & 0x3fff
		value := data[offset+linuxNDPAttributeHeader : offset+length]
		switch attributeType {
		case linuxNDADestination:
			var ok bool
			destination, ok = netip.AddrFromSlice(value)
			if !ok {
				return nil, false, fmt.Errorf("invalid neighbor destination")
			}
			if family == unix.AF_INET {
				destination = destination.Unmap()
				if !destination.Is4() {
					return nil, false, fmt.Errorf("invalid IPv4 neighbor destination")
				}
			} else if !destination.Is6() || destination.Is4In6() {
				return nil, false, fmt.Errorf("invalid IPv6 neighbor destination")
			}
		case linuxNDALinkLayerAddress:
			hardware = append(net.HardwareAddr(nil), value...)
		}
		offset += (length + 3) &^ 3
	}
	if destination == target.WithZone("").Unmap() {
		if len(hardware) == 0 {
			return nil, false, nil
		}
		return hardware, true, nil
	}
	return nil, false, nil
}
