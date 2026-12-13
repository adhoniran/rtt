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

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"time"
)

type ProbeSummary struct {
	Target    string
	Protocol  string
	Attempted int
	Received  int
	MinRTT    time.Duration
	AvgRTT    time.Duration
	MaxRTT    time.Duration
	StdDevRTT time.Duration
	HasRTT    bool
	Jitter    time.Duration
	HasJitter bool
}

type probeStats struct {
	attempted      int
	received       int
	minRTT         time.Duration
	maxRTT         time.Duration
	meanRTT        float64
	varianceSum    float64
	jitterEnabled  bool
	jitterSum      float64
	jitterPairs    int
	previousRTT    time.Duration
	hasPreviousRTT bool
}

func newProbeStats(jitterEnabled bool) probeStats {
	return probeStats{jitterEnabled: jitterEnabled}
}

func (s *probeStats) recordAttempt() {
	s.attempted++
}

func (s *probeStats) recordSuccess(rtt time.Duration) {
	s.received++
	if s.received == 1 || rtt < s.minRTT {
		s.minRTT = rtt
	}
	if s.received == 1 || rtt > s.maxRTT {
		s.maxRTT = rtt
	}

	delta := float64(rtt) - s.meanRTT
	s.meanRTT += delta / float64(s.received)
	s.varianceSum += delta * (float64(rtt) - s.meanRTT)

	if s.jitterEnabled && s.hasPreviousRTT {
		s.jitterSum += math.Abs(float64(rtt) - float64(s.previousRTT))
		s.jitterPairs++
	}
	s.previousRTT = rtt
	s.hasPreviousRTT = true
}

func (s *probeStats) summary(target, protocol string) ProbeSummary {
	summary := ProbeSummary{
		Target:    target,
		Protocol:  protocol,
		Attempted: s.attempted,
		Received:  s.received,
		HasRTT:    s.received > 0,
	}
	if s.received == 0 {
		return summary
	}

	summary.MinRTT = s.minRTT
	summary.AvgRTT = time.Duration(s.meanRTT)
	summary.MaxRTT = s.maxRTT
	summary.StdDevRTT = time.Duration(math.Sqrt(math.Max(0, s.varianceSum/float64(s.received))))
	if s.jitterEnabled && s.jitterPairs > 0 {
		summary.Jitter = time.Duration(s.jitterSum / float64(s.jitterPairs))
		summary.HasJitter = true
	}

	return summary
}

func SummarizeDurations(cfg *AppConfig, target, protocol string, attempted int, durations []time.Duration) ProbeSummary {
	jitterEnabled := cfg != nil && cfg.Jitter
	stats := newProbeStats(jitterEnabled)
	stats.attempted = attempted
	for _, duration := range durations {
		stats.recordSuccess(duration)
	}
	return stats.summary(target, protocol)
}

func meanRTTVariation(durations []time.Duration) (time.Duration, bool) {
	if len(durations) < 2 {
		return 0, false
	}

	var total time.Duration
	for i := 1; i < len(durations); i++ {
		delta := durations[i] - durations[i-1]
		if delta < 0 {
			delta = -delta
		}
		total += delta
	}

	return total / time.Duration(len(durations)-1), true
}

func formatDuration(duration time.Duration) string {
	return FormatDuration(duration)
}

func FormatDuration(duration time.Duration) string {
	return fmt.Sprintf("%.2fms", float64(duration)/float64(time.Millisecond))
}

func formatProbeTarget(host, ip string) string {
	if ip == "" {
		return host
	}

	hostname := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsedHost
	}
	if hostIP, err := netip.ParseAddr(strings.Trim(hostname, "[]")); err == nil {
		addressIP, addressErr := netip.ParseAddr(strings.SplitN(ip, "%", 2)[0])
		if addressErr == nil && hostIP.WithZone("") == addressIP.WithZone("") {
			return host
		}
	}

	return fmt.Sprintf("%s (%s)", host, ip)
}

func probeAddressIP(address net.Addr) string {
	switch address := address.(type) {
	case *net.IPAddr:
		if address.Zone != "" {
			return address.IP.String() + "%" + address.Zone
		}
		return address.IP.String()
	case *net.TCPAddr:
		if address.Zone != "" {
			return address.IP.String() + "%" + address.Zone
		}
		return address.IP.String()
	case *net.UDPAddr:
		if address.Zone != "" {
			return address.IP.String() + "%" + address.Zone
		}
		return address.IP.String()
	default:
		return ""
	}
}

func formatProbeTargetFromAddr(host string, address net.Addr) string {
	return formatProbeTarget(host, probeAddressIP(address))
}

func formatProbeTargetFromError(host string, err error) string {
	var networkError *net.OpError
	if errors.As(err, &networkError) {
		return formatProbeTargetFromAddr(host, networkError.Addr)
	}
	return host
}
