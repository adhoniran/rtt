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
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

type silentLogger struct{}

func (*silentLogger) Fatalf(_ string, _ ...interface{}) {}
func (*silentLogger) Errorf(_ string, _ ...interface{}) {}
func (*silentLogger) Warnf(_ string, _ ...interface{})  {}
func (*silentLogger) Infof(_ string, _ ...interface{})  {}
func (*silentLogger) Debugf(_ string, _ ...interface{}) {}
func (*silentLogger) Tracef(_ string, _ ...interface{}) {}

const icmpBatchSize = 1024

func newICMPPinger(cfg *AppConfig) (*probing.Pinger, error) {
	target := cfg.Target
	network := icmpNetwork(cfg)
	if network != "" {
		address, err := net.ResolveIPAddr(network, target)
		if err != nil {
			return nil, fmt.Errorf("resolve ICMP target using %s: %w", network, err)
		}
		if cfg.IPv4 && address.IP.To4() == nil {
			return nil, fmt.Errorf("target %q did not resolve to an IPv4 address", cfg.Target)
		}
		if cfg.IPv6 && (address.IP.To4() != nil || address.IP.To16() == nil) {
			return nil, fmt.Errorf("target %q did not resolve to an IPv6 address", cfg.Target)
		}
		target = address.String()
	}

	pinger, err := probing.NewPinger(target)
	if err != nil {
		return nil, err
	}
	if network != "" {
		pinger.SetNetwork(network)
	}
	return pinger, nil
}

type seqTracker struct {
	mu            sync.Mutex
	eventsMu      sync.Mutex
	pending       map[int]pendingICMPProbe
	completed     map[int]completedICMPProbe
	timeout       time.Duration
	nextSequence  int
	receivedCount int
	terminalCount int
	closed        bool
	stats         *probeStats
}

type pendingICMPProbe struct {
	timer     *time.Timer
	sizeBytes int
}

type completedICMPProbe struct {
	rtt     time.Duration
	replied bool
}

type timedOutICMPProbe struct {
	sequence  int
	sizeBytes int
}

func newSeqTracker(timeout time.Duration, jitterEnabled bool) *seqTracker {
	stats := newProbeStats(jitterEnabled)
	return newSeqTrackerForBatch(timeout, &stats, 0)
}

func newSeqTrackerForBatch(timeout time.Duration, stats *probeStats, firstSequence int) *seqTracker {
	return &seqTracker{
		pending:      make(map[int]pendingICMPProbe),
		completed:    make(map[int]completedICMPProbe),
		timeout:      timeout,
		nextSequence: firstSequence,
		stats:        stats,
	}
}

func effectiveICMPInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	return interval
}

func (t *seqTracker) recordSent(sequence, sizeBytes int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return false
	}
	t.stats.recordAttempt()
	t.pending[sequence] = pendingICMPProbe{sizeBytes: sizeBytes}
	return true
}

func (t *seqTracker) attachTimer(sequence int, timer *time.Timer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if probe, ok := t.pending[sequence]; ok && !t.closed {
		probe.timer = timer
		t.pending[sequence] = probe
		return
	}
	timer.Stop()
}

func (t *seqTracker) recordReply(sequence int, rtt time.Duration) (int, int, int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || rtt > t.timeout {
		return 0, t.receivedCount, t.terminalCount, false
	}
	probe, ok := t.pending[sequence]
	if !ok {
		return 0, t.receivedCount, t.terminalCount, false
	}
	if probe.timer != nil {
		probe.timer.Stop()
	}
	delete(t.pending, sequence)
	t.completed[sequence] = completedICMPProbe{rtt: rtt, replied: true}
	t.receivedCount++
	t.terminalCount++
	t.drainLocked()
	return probe.sizeBytes, t.receivedCount, t.terminalCount, true
}

func (t *seqTracker) recordTimeout(sequence int) (int, int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return 0, t.terminalCount, false
	}
	probe, ok := t.pending[sequence]
	if !ok {
		return 0, t.terminalCount, false
	}
	delete(t.pending, sequence)
	t.completed[sequence] = completedICMPProbe{}
	t.terminalCount++
	t.drainLocked()
	return probe.sizeBytes, t.terminalCount, true
}

func (t *seqTracker) drainLocked() {
	for {
		probe, ok := t.completed[t.nextSequence]
		if !ok {
			return
		}
		delete(t.completed, t.nextSequence)
		if probe.replied {
			t.stats.recordSuccess(probe.rtt)
		}
		t.nextSequence++
	}
}

func (t *seqTracker) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func (t *seqTracker) finishBatch() []timedOutICMPProbe {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true

	timeouts := make([]timedOutICMPProbe, 0, len(t.pending))
	for sequence, probe := range t.pending {
		if probe.timer != nil {
			probe.timer.Stop()
		}
		t.completed[sequence] = completedICMPProbe{}
		timeouts = append(timeouts, timedOutICMPProbe{sequence: sequence, sizeBytes: probe.sizeBytes})
		t.terminalCount++
		delete(t.pending, sequence)
	}
	sort.Slice(timeouts, func(i, j int) bool {
		return timeouts[i].sequence < timeouts[j].sequence
	})
	t.drainLocked()
	for len(t.completed) > 0 {
		nearestSequence, nearestDistance := -1, int(^uint(0)>>1)
		for sequence := range t.completed {
			distance := sequence - t.nextSequence
			if distance < nearestDistance {
				nearestSequence, nearestDistance = sequence, distance
			}
		}
		if nearestSequence < 0 {
			break
		}
		t.nextSequence = nearestSequence
		t.drainLocked()
	}
	return timeouts
}

func (t *seqTracker) finish(target string) (ProbeSummary, []timedOutICMPProbe) {
	timeouts := t.finishBatch()
	return t.stats.summary(target, "ICMP"), timeouts
}

func RunICMP(ctx context.Context, cfg *AppConfig, reporter ProbeReporter) error {
	pinger, err := newICMPPinger(cfg)
	if err != nil {
		return fmt.Errorf("initialize ICMP pinger: %w", err)
	}
	address := pinger.IPAddr().String()
	probeTarget := formatProbeTarget(cfg.Target, address)
	interval := effectiveICMPInterval(time.Duration(cfg.Delay) * time.Second)
	timeout := time.Duration(cfg.Timeout) * time.Millisecond
	stats := newProbeStats(cfg.Jitter)

	reportProbe(reporter, ProbeEvent{Kind: ProbeStarted, Protocol: "ICMP", Target: cfg.Target, Address: address})
	defer func() {
		reportProbe(reporter, ProbeEvent{Kind: ProbeFinished, Protocol: "ICMP", Summary: stats.summary(probeTarget, "ICMP")})
	}()

	for cfg.Count == 0 || stats.attempted < cfg.Count {
		if err := ctx.Err(); err != nil {
			return nil
		}

		batchCount := icmpBatchSize
		if cfg.Count > 0 && cfg.Count-stats.attempted < batchCount {
			batchCount = cfg.Count - stats.attempted
		}
		if batchCount <= 0 {
			return nil
		}

		if stats.attempted > 0 {
			resolvedConfig := *cfg
			resolvedConfig.Target = address
			pinger, err = newICMPPinger(&resolvedConfig)
			if err != nil {
				return fmt.Errorf("initialize ICMP pinger: %w", err)
			}
		}
		if cfg.Cisco {
			pinger.SetLogger(&silentLogger{})
		}
		Platform.ConfigurePinger(pinger)
		pinger.Count = batchCount
		pinger.Size = cfg.Size
		pinger.TTL = cfg.TTL
		pinger.Interval = interval
		pinger.Timeout = time.Duration(batchCount)*interval + timeout
		pinger.RecordRtts = false
		pinger.RecordTTLs = false
		if cfg.Interface != "" {
			pinger.InterfaceName = cfg.Interface
		}
		if cfg.MTU {
			pinger.SetDoNotFragment(true)
		}

		sequenceBase := stats.attempted
		receivedBeforeBatch := stats.received
		tracker := newSeqTrackerForBatch(timeout, &stats, sequenceBase)
		finalizeBatch := func() {
			tracker.eventsMu.Lock()
			defer tracker.eventsMu.Unlock()
			if tracker.isClosed() {
				return
			}
			for _, timeoutProbe := range tracker.finishBatch() {
				reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ICMP", Target: probeTarget, Sequence: timeoutProbe.sequence + 1, Outcome: "timeout", SizeBytes: timeoutProbe.sizeBytes, SizeKind: "ICMP message", SizeKnown: true})
				if cfg.Beep {
					SM.Play(Failure)
				}
			}
		}

		pinger.OnSend = func(pkt *probing.Packet) {
			sequence := sequenceBase + pkt.Seq
			if !tracker.recordSent(sequence, pkt.Nbytes) {
				return
			}
			timer := time.AfterFunc(timeout, func() {
				tracker.eventsMu.Lock()
				defer tracker.eventsMu.Unlock()
				sizeBytes, terminal, pending := tracker.recordTimeout(sequence)
				if pending {
					reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ICMP", Target: probeTarget, Sequence: sequence + 1, Outcome: "timeout", SizeBytes: sizeBytes, SizeKind: "ICMP message", SizeKnown: true})
					if cfg.Beep {
						SM.Play(Failure)
					}
					if terminal >= batchCount {
						pinger.Stop()
					}
				}
			})
			tracker.attachTimer(sequence, timer)
		}

		pinger.OnRecv = func(pkt *probing.Packet) {
			sequence := sequenceBase + pkt.Seq
			tracker.eventsMu.Lock()
			sizeBytes, received, terminal, accepted := tracker.recordReply(sequence, pkt.Rtt)
			if accepted {
				reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ICMP", Target: probeTarget, Sequence: sequence + 1, Outcome: "reply", RTT: pkt.Rtt, SizeBytes: sizeBytes, SizeKind: "ICMP message", SizeKnown: true, Success: true})
				if cfg.Beep {
					SM.Play(Success)
				}
			}
			tracker.eventsMu.Unlock()

			if accepted && ((cfg.StopAfter > 0 && receivedBeforeBatch+received >= cfg.StopAfter) || terminal >= batchCount) {
				pinger.Stop()
			}
		}

		pinger.OnDuplicateRecv = func(pkt *probing.Packet) {
			sequence := sequenceBase + pkt.Seq
			tracker.eventsMu.Lock()
			defer tracker.eventsMu.Unlock()
			if !tracker.isClosed() {
				reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ICMP", Target: probeTarget, Sequence: sequence + 1, Outcome: "reply", RTT: pkt.Rtt, SizeBytes: pkt.Nbytes, SizeKind: "ICMP message", SizeKnown: true, Success: true, Duplicate: true})
			}
		}

		pinger.OnSendError = func(pkt *probing.Packet, err error) {
			sequence := sequenceBase + pkt.Seq
			tracker.eventsMu.Lock()
			defer tracker.eventsMu.Unlock()
			if !tracker.isClosed() {
				reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "ICMP", Target: probeTarget, Sequence: sequence + 1, Outcome: "send error", Err: err, SizeBytes: pkt.Nbytes, SizeKind: "ICMP message"})
				if cfg.Beep {
					SM.Play(Failure)
				}
			}
		}
		pinger.OnFinish = func(_ *probing.Statistics) { finalizeBatch() }

		done := make(chan error, 1)
		go func() {
			done <- pinger.Run()
		}()

		select {
		case <-ctx.Done():
			pinger.Stop()
			err = <-done
		case err = <-done:
		}
		finalizeBatch()
		if err != nil {
			return fmt.Errorf("run ICMP pinger: %w", err)
		}
		if ctx.Err() != nil || (cfg.StopAfter > 0 && stats.received >= cfg.StopAfter) {
			return nil
		}
		if stats.attempted == sequenceBase {
			return fmt.Errorf("ICMP pinger finished without sending a probe")
		}
	}
	return nil
}
