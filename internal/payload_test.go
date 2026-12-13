// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"bytes"
	"testing"
)

func TestGetPayloadReturnsProtocolPayloads(t *testing.T) {
	tests := []struct {
		name string
		port int
		want []byte
	}{
		{name: "echo", port: 7, want: []byte("echo ping")},
		{name: "dns", port: 53, want: []byte{0x12, 0x34, 0x01, 0x00}},
		{name: "ntp", port: 123, want: []byte{0x1b}},
		{name: "snmp", port: 161, want: []byte{0x30, 0x29}},
		{name: "quic", port: 443, want: []byte{0xc0}},
		{name: "ssrp", port: 1434, want: []byte{0x02}},
		{name: "sip", port: 5060, want: []byte("OPTIONS sip:ping@127.0.0.1")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := GetPayload("udp", test.port, "")
			if !bytes.HasPrefix(got, test.want) {
				t.Fatalf("GetPayload(udp, %d) = %x, want prefix %x", test.port, got, test.want)
			}
			if test.port == 123 && len(got) != 48 {
				t.Fatalf("NTP payload length = %d, want 48", len(got))
			}
		})
	}
}

func TestGetPayloadCustomAndUnsupportedPayloads(t *testing.T) {
	if got := GetPayload("udp", 53, "custom"); !bytes.Equal(got, []byte("custom")) {
		t.Fatalf("custom payload = %q, want %q", got, "custom")
	}
	if got := GetPayload("udp", 9999, ""); got != nil {
		t.Fatalf("unsupported UDP payload = %x, want nil", got)
	}
	if got := GetPayload("tcp", 80, ""); got != nil {
		t.Fatalf("unsupported TCP payload = %x, want nil", got)
	}
}
