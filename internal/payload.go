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

package internal

func GetPayload(protocol string, port int, customPayload string) []byte {
	if customPayload != "" {
		return []byte(customPayload)
	}

	if protocol == "udp" {
		switch port {
		case 7: // Echo
			return []byte("echo ping")
		case 53: // DNS Query (example.com A record)
			return []byte{
				0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x07, 0x65, 0x78, 0x61,
				0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
				0x00, 0x00, 0x01, 0x00, 0x01,
			}
		case 123: // NTP Client Request
			payload := make([]byte, 48)
			payload[0] = 0x1b // Version 3, Client mode
			return payload
		case 161: // SNMP GetRequest
			return []byte{
				0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70,
				0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0, 0x1c, 0x02,
				0x04, 0x1a, 0x00, 0x17, 0xa5, 0x02, 0x01, 0x00,
				0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06,
				0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01,
				0x00, 0x05, 0x00,
			}
		case 443: // QUIC Initial
			// Dummy QUIC initial packet
			return []byte{
				0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x02,
				0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x08, 0x01,
				0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
			}
		case 1434: // SSRP
			return []byte{0x02}
		case 5060: // SIP OPTIONS
			return []byte("OPTIONS sip:ping@127.0.0.1 SIP/2.0\r\nTo: <sip:ping@127.0.0.1>\r\nFrom: <sip:ping@127.0.0.1>;tag=123\r\nCall-ID: 123\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
		}
	} /* else if protocol == "tcp" {
		switch port {
		case 80: // HTTP GET
			return []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
		case 443: // TLS Client Hello
			return []byte{
				0x16, 0x03, 0x01, 0x00, 0xc4, 0x01, 0x00, 0x00,
				0xc0, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
				// This is just a minimal start, full ClientHello is long.
			}
		case 7: // Echo
			return []byte("echo ping")
		}
	} */

	return nil
}
