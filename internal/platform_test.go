// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"net"
	"runtime"
	"testing"
)

type testPinger struct {
	privileged bool
}

func (p *testPinger) SetPrivileged(privileged bool) {
	p.privileged = privileged
}

func TestPlatformInterfaceAndDefaults(t *testing.T) {
	if Platform == nil {
		t.Fatal("platform implementation is not initialized")
	}
	if Platform.SoRcvTimeo() <= 0 {
		t.Errorf("SO_RCVTIMEO constant = %d, want a positive value", Platform.SoRcvTimeo())
	}
	if got := Platform.PrivilegeHint(); got == "" {
		t.Error("PrivilegeHint() returned an empty message")
	}

	pinger := &testPinger{}
	Platform.ConfigurePinger(pinger)
	if pinger.privileged {
		t.Errorf("pinger privileged = %t, want false on %s", pinger.privileged, runtime.GOOS)
	}

	timeval := makeTimeval(1234)
	if got := int64(timeval.Sec); got != 1 {
		t.Errorf("timeval seconds = %d, want 1", got)
	}
	if got := int64(timeval.Usec); got != 234000 {
		t.Errorf("timeval microseconds = %d, want 234000", got)
	}
}

func TestPlatformAppliesTTLToUDPConnection(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close UDP connection: %v", err)
		}
	})

	rawConn, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("get UDP socket handle: %v", err)
	}
	var optionErr error
	if err := rawConn.Control(func(fd uintptr) {
		optionErr = Platform.SetSocketOptions(fd, &AppConfig{TTL: 64})
	}); err != nil {
		t.Fatalf("control UDP socket: %v", err)
	}
	if optionErr != nil {
		t.Fatalf("set UDP TTL: %v", optionErr)
	}
}
