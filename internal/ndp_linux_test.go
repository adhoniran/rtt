// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

//go:build linux

package internal

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxNDPNotificationsUseUnprivilegedRouteNetlink(t *testing.T) {
	fd, err := openLinuxNDPNotificationSocket()
	if err != nil {
		t.Fatalf("subscribe to neighbor notifications without a raw packet socket: %v", err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close neighbor notification socket: %v", err)
	}
}

func TestWaitLinuxNDPNotificationHonorsCancellation(t *testing.T) {
	fd, err := openLinuxNDPNotificationSocket()
	if err != nil {
		t.Fatalf("subscribe to neighbor notifications: %v", err)
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("close neighbor notification socket: %v", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(20*time.Millisecond, cancel)
	defer timer.Stop()

	_, err = waitLinuxNDPNotification(ctx, fd, 1<<30, netip.MustParseAddr("2001:db8::1"), time.Now().Add(time.Second))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waitLinuxNDPNotification() error = %v, want context cancellation", err)
	}
}

func TestWaitLinuxNDPNotificationHonorsDeadline(t *testing.T) {
	fd, err := openLinuxNDPNotificationSocket()
	if err != nil {
		t.Fatalf("subscribe to neighbor notifications: %v", err)
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			t.Errorf("close neighbor notification socket: %v", err)
		}
	}()

	_, err = waitLinuxNDPNotification(context.Background(), fd, 1<<30, netip.MustParseAddr("2001:db8::1"), time.Now().Add(20*time.Millisecond))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("waitLinuxNDPNotification() error = %v, want deadline exceeded", err)
	}
}

func TestWaitLinuxNDPNotificationClassifiesMatchingNetlinkEvidence(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("create deterministic notification socket pair: %v", err)
	}
	defer func() {
		for _, fd := range sockets {
			if err := unix.Close(fd); err != nil {
				t.Errorf("close notification socket: %v", err)
			}
		}
	}()

	target := netip.MustParseAddr("2001:db8::10")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	for _, message := range []syscall.NetlinkMessage{
		linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, netip.MustParseAddr("2001:db8::11"), hardware),
		linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware),
	} {
		if _, err := unix.Write(sockets[1], marshalLinuxNetlinkMessage(message)); err != nil {
			t.Fatalf("queue deterministic neighbor notification: %v", err)
		}
	}

	got, err := waitLinuxNDPNotification(context.Background(), sockets[0], 7, target, time.Now().Add(time.Second))
	if !errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
		t.Fatalf("waitLinuxNDPNotification() error = %v, want uncorrelated neighbor evidence", err)
	}
	if got.String() != hardware.String() {
		t.Fatalf("waitLinuxNDPNotification() hardware = %s, want %s", got, hardware)
	}
}

func TestWaitLinuxNDPNotificationRejectsMalformedNetlinkMessage(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("create deterministic notification socket pair: %v", err)
	}
	defer func() {
		for _, fd := range sockets {
			if err := unix.Close(fd); err != nil {
				t.Errorf("close notification socket: %v", err)
			}
		}
	}()

	if _, err := unix.Write(sockets[1], make([]byte, linuxNDPNetlinkHeaderSize)); err != nil {
		t.Fatalf("queue malformed neighbor notification: %v", err)
	}

	_, err = waitLinuxNDPNotification(context.Background(), sockets[0], 7, netip.MustParseAddr("2001:db8::10"), time.Now().Add(time.Second))
	if err == nil || !strings.Contains(err.Error(), "parse neighbor update:") {
		t.Fatalf("waitLinuxNDPNotification() error = %v, want malformed netlink parse error", err)
	}
}

func TestLinuxARPNeighborAddressUsesUnprivilegedRouteNetlink(t *testing.T) {
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("find loopback interface: %v", err)
	}

	if _, err := linuxARPNeighborAddress(context.Background(), iface.Index, netip.MustParseAddr("192.0.2.1")); err != nil {
		t.Fatalf("read IPv4 neighbor table without a raw packet socket: %v", err)
	}
}

func TestLinuxNDPMessageSizeIsUnavailable(t *testing.T) {
	if size, known := ndpMessageSize(&net.Interface{}); known || size != 0 {
		t.Fatalf("ndpMessageSize() = (%d, %t), want (0, false)", size, known)
	}
}

func TestLinuxNDPTimeoutResultReportsCacheWithoutRTT(t *testing.T) {
	target := netip.MustParseAddr("fe80::1")
	hardware := net.HardwareAddr{0x10, 0x41, 0x21, 0x41, 0x7c, 0x00}
	result, err := linuxNDPTimeoutResult(context.Background(), 7, target, os.ErrDeadlineExceeded,
		func(ctx context.Context, interfaceIndex int, gotTarget netip.Addr) (net.HardwareAddr, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("cache lookup context has no timeout")
			}
			if interfaceIndex != 7 || gotTarget != target {
				t.Fatalf("cache lookup target = %s on interface %d, want %s on interface 7", gotTarget, interfaceIndex, target)
			}
			return hardware, nil
		})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("linuxNDPTimeoutResult() error = %v, want deadline exceeded", err)
	}
	if !result.CacheEntry || result.Hardware.String() != hardware.String() {
		t.Fatalf("result = %+v, want cached MAC %s", result, hardware)
	}
	if result.RTT != 0 {
		t.Fatalf("cached result RTT = %s, want zero because no fresh response was measured", result.RTT)
	}
}

func TestLinuxNDPTimeoutResultLeavesMissingCacheUnmarked(t *testing.T) {
	result, err := linuxNDPTimeoutResult(context.Background(), 7, netip.MustParseAddr("fe80::1"), os.ErrDeadlineExceeded,
		func(context.Context, int, netip.Addr) (net.HardwareAddr, error) {
			return nil, nil
		})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("linuxNDPTimeoutResult() error = %v, want deadline exceeded", err)
	}
	if result.CacheEntry || len(result.Hardware) != 0 {
		t.Fatalf("result = %+v, want no cache entry", result)
	}
}

func TestLinuxNDPTimeoutResultDoesNotLookUpCacheAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	lookupCalled := false

	result, err := linuxNDPTimeoutResult(ctx, 7, netip.MustParseAddr("fe80::1"), os.ErrDeadlineExceeded,
		func(context.Context, int, netip.Addr) (net.HardwareAddr, error) {
			lookupCalled = true
			return net.HardwareAddr{0x10, 0x41, 0x21, 0x41, 0x7c, 0x00}, nil
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("linuxNDPTimeoutResult() error = %v, want context cancellation", err)
	}
	if lookupCalled {
		t.Fatal("linuxNDPTimeoutResult() performed cache lookup after cancellation")
	}
	if len(result.Hardware) != 0 || result.CacheEntry || result.RTT != 0 {
		t.Fatalf("result = %+v, want no hardware, cache classification, or RTT", result)
	}
}

func TestLinuxNDPTimeoutResultDoesNotClassifyCacheWhenLookupIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hardware := net.HardwareAddr{0x10, 0x41, 0x21, 0x41, 0x7c, 0x00}

	result, err := linuxNDPTimeoutResult(ctx, 7, netip.MustParseAddr("fe80::1"), os.ErrDeadlineExceeded,
		func(context.Context, int, netip.Addr) (net.HardwareAddr, error) {
			cancel()
			return hardware, nil
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("linuxNDPTimeoutResult() error = %v, want context cancellation", err)
	}
	if len(result.Hardware) != 0 || result.CacheEntry || result.RTT != 0 {
		t.Fatalf("result = %+v, want canceled lookup not to produce cache, hardware, or RTT", result)
	}
}

func TestParseLinuxNDPNeighbor(t *testing.T) {
	target := netip.MustParseAddr("2001:db8::10")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	t.Run("matching neighbor", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware)
		got, matched, err := parseLinuxNDPNotification(message, 7, target)
		if !errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
			t.Fatalf("parseLinuxNDPNotification() error = %v, want uncorrelated neighbor evidence", err)
		}
		if !matched || got.String() != hardware.String() {
			t.Fatalf("neighbor = %s, matched=%t; want %s, true", got, matched, hardware)
		}
		if outcome, probeErr := ndpProbeFailure(err); outcome != "neighbor evidence unconfirmed" || probeErr != nil {
			t.Fatalf("ndpProbeFailure() = (%q, %v), want unconfirmed evidence", outcome, probeErr)
		}
	})

	t.Run("other interface", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 8, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; want false, nil", matched, err)
		}
	})

	t.Run("other target", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, netip.MustParseAddr("2001:db8::11"), hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; want false, nil", matched, err)
		}
	})

	t.Run("failed neighbor", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_FAILED, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; want false, nil", matched, err)
		}
	})

	t.Run("stale neighbor", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_STALE, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; stale entry must not count as a reply", matched, err)
		}
		cached, matched, err := parseLinuxNeighborWithStates(message, 7, target, unix.AF_INET6, linuxCachedNeighborStates)
		if err != nil {
			t.Fatalf("parseLinuxNeighborWithStates() for cached entry: %v", err)
		}
		if !matched || cached.String() != hardware.String() {
			t.Fatalf("cached neighbor = %s, matched=%t; want %s, true", cached, matched, hardware)
		}
	})

	t.Run("incomplete neighbor", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_INCOMPLETE, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; incomplete entry must not count as a reply", matched, err)
		}
	})

	t.Run("permanent cache entry", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_PERMANENT, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; a permanent cache entry must not count as a reply", matched, err)
		}
	})

	t.Run("noarp cache entry", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_NOARP, target, hardware)
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; a noarp cache entry must not count as a reply", matched, err)
		}
	})

	t.Run("neighbor table dump is not a notification", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware)
		message.Header.Type = unix.RTM_GETNEIGH
		if _, matched, err := parseLinuxNDPNotification(message, 7, target); err != nil || matched {
			t.Fatalf("parseLinuxNDPNotification() matched=%t, err=%v; a cache dump must not count as a reply", matched, err)
		}
	})

	t.Run("malformed attribute", func(t *testing.T) {
		message := linuxNDPNeighborMessage(7, unix.NUD_REACHABLE, target, hardware)
		firstAttributeSize := (linuxNDPAttributeHeader + 16 + 3) &^ 3
		binary.NativeEndian.PutUint16(message.Data[linuxNDPNeighborSize+firstAttributeSize:], 1)
		if _, _, err := parseLinuxNDPNotification(message, 7, target); err == nil {
			t.Fatal("parseLinuxNDPNotification() error = nil, want malformed attribute error")
		}
	})
}

func TestParseLinuxARPNeighbor(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.10")
	hardware := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	data := make([]byte, linuxNDPNeighborSize)
	data[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(data[4:8], 7)
	binary.NativeEndian.PutUint16(data[8:10], unix.NUD_REACHABLE)
	address := target.As4()
	data = appendLinuxNDPAttribute(data, linuxNDADestination, address[:])
	data = appendLinuxNDPAttribute(data, linuxNDALinkLayerAddress, hardware)
	message := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH}, Data: data}

	got, matched, err := parseLinuxNeighbor(message, 7, target, unix.AF_INET)
	if err != nil {
		t.Fatalf("parseLinuxNeighbor(): %v", err)
	}
	if !matched || got.String() != hardware.String() {
		t.Fatalf("neighbor = %s, matched=%t; want %s, true", got, matched, hardware)
	}
}

func linuxNDPNeighborMessage(interfaceIndex int, state uint16, target netip.Addr, hardware net.HardwareAddr) syscall.NetlinkMessage {
	address := target.As16()
	data := make([]byte, linuxNDPNeighborSize)
	data[0] = unix.AF_INET6
	binary.NativeEndian.PutUint32(data[4:8], uint32(interfaceIndex))
	binary.NativeEndian.PutUint16(data[8:10], state)
	data = appendLinuxNDPAttribute(data, linuxNDADestination, address[:])
	data = appendLinuxNDPAttribute(data, linuxNDALinkLayerAddress, hardware)
	return syscall.NetlinkMessage{
		Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH},
		Data:   data,
	}
}

func appendLinuxNDPAttribute(data []byte, attributeType uint16, value []byte) []byte {
	length := linuxNDPAttributeHeader + len(value)
	attribute := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(attribute[:2], uint16(length))
	binary.NativeEndian.PutUint16(attribute[2:4], attributeType)
	copy(attribute[linuxNDPAttributeHeader:], value)
	return append(data, attribute...)
}

func marshalLinuxNetlinkMessage(message syscall.NetlinkMessage) []byte {
	buffer := make([]byte, linuxNDPNetlinkHeaderSize+len(message.Data))
	binary.NativeEndian.PutUint32(buffer[0:4], uint32(len(buffer)))
	binary.NativeEndian.PutUint16(buffer[4:6], message.Header.Type)
	binary.NativeEndian.PutUint16(buffer[6:8], message.Header.Flags)
	binary.NativeEndian.PutUint32(buffer[8:12], message.Header.Seq)
	binary.NativeEndian.PutUint32(buffer[12:16], message.Header.Pid)
	copy(buffer[linuxNDPNetlinkHeaderSize:], message.Data)
	return buffer
}
