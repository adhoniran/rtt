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

type AppConfig struct {
	Target           string
	ModeICMP         bool
	ModeTCP          bool
	ModeUDP          bool
	ModeARP          bool
	ModeNDP          bool
	Count            int
	Delay            int
	Timeout          int
	TTL              int
	Port             int
	Size             int
	Interface        string
	Payload          string
	Numeric          bool
	Timestamp        bool
	Beep             bool
	Jitter           bool
	MTU              bool
	Route            bool
	StopAfter        int
	StopAfterSeconds int
	Cisco            bool
	IPv4             bool
	IPv6             bool
	Version          bool
	MaxHops          int
}

func transportNetwork(protocol string, cfg *AppConfig) string {
	if cfg.IPv4 {
		return protocol + "4"
	}
	if cfg.IPv6 {
		return protocol + "6"
	}
	return protocol
}

func icmpNetwork(cfg *AppConfig) string {
	if cfg.IPv4 {
		return "ip4"
	}
	if cfg.IPv6 {
		return "ip6"
	}
	return ""
}
