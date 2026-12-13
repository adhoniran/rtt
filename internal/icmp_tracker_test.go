// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"testing"
	"time"
)

func TestSeqTrackerDrainsRepliesInSequenceOrder(t *testing.T) {
	tracker := newSeqTracker(time.Second, true)
	for sequence := 0; sequence < 3; sequence++ {
		if !tracker.recordSent(sequence, 64) {
			t.Fatalf("record sequence %d as sent", sequence)
		}
	}

	if _, _, _, accepted := tracker.recordReply(2, 30*time.Millisecond); !accepted {
		t.Fatal("out-of-order response for sequence 2 was rejected")
	}
	if tracker.stats.received != 0 {
		t.Fatalf("received count before sequence 0 is resolved = %d, want 0", tracker.stats.received)
	}
	if _, _, _, accepted := tracker.recordReply(0, 10*time.Millisecond); !accepted {
		t.Fatal("response for sequence 0 was rejected")
	}
	if tracker.stats.received != 1 {
		t.Fatalf("ordered received count = %d, want 1 while sequence 1 is pending", tracker.stats.received)
	}
	if size, _, timedOut := tracker.recordTimeout(1); !timedOut || size != 64 {
		t.Fatalf("sequence 1 timeout = size %d, accepted %t; want size 64 and accepted", size, timedOut)
	}

	summary, timeouts := tracker.finish("host")
	if summary.Attempted != 3 || summary.Received != 2 || !summary.HasJitter || summary.Jitter != 20*time.Millisecond {
		t.Fatalf("summary = %+v, want 3 attempted, 2 received and 20ms sequence jitter", summary)
	}
	if len(timeouts) != 0 {
		t.Fatalf("finish timeouts = %v, want none", timeouts)
	}
}

func TestSeqTrackerIgnoresDuplicateAndLateReplies(t *testing.T) {
	tracker := newSeqTracker(time.Second, true)
	tracker.recordSent(0, 64)
	if _, _, timedOut := tracker.recordTimeout(0); !timedOut {
		t.Fatal("sequence 0 did not transition to timeout")
	}
	if _, _, _, accepted := tracker.recordReply(0, 10*time.Millisecond); accepted {
		t.Fatal("late response after timeout was accepted")
	}

	tracker.recordSent(1, 64)
	if _, _, _, accepted := tracker.recordReply(1, 20*time.Millisecond); !accepted {
		t.Fatal("response for sequence 1 was rejected")
	}
	if _, _, _, accepted := tracker.recordReply(1, 21*time.Millisecond); accepted {
		t.Fatal("duplicate response for sequence 1 was accepted")
	}

	summary, _ := tracker.finish("host")
	if summary.Attempted != 2 || summary.Received != 1 || summary.HasJitter {
		t.Fatalf("summary = %+v, want 2 attempted, 1 received and no jitter", summary)
	}
}

func TestSeqTrackerFinalizesPendingProbesOnFinish(t *testing.T) {
	tracker := newSeqTracker(time.Hour, true)
	tracker.recordSent(0, 64)
	tracker.recordSent(1, 72)
	if _, _, _, accepted := tracker.recordReply(1, 20*time.Millisecond); !accepted {
		t.Fatal("out-of-order response was rejected")
	}

	summary, timeouts := tracker.finish("host")
	if summary.Attempted != 2 || summary.Received != 1 || summary.HasJitter {
		t.Fatalf("summary = %+v, want 2 attempted, 1 received and no jitter", summary)
	}
	if len(timeouts) != 1 || timeouts[0] != (timedOutICMPProbe{sequence: 0, sizeBytes: 64}) {
		t.Fatalf("finalized timeouts = %+v, want sequence 0 with size 64", timeouts)
	}
}

func TestSeqTrackerRemainsBoundedAcrossManyBatches(t *testing.T) {
	const total = 200_000
	stats := newProbeStats(true)
	for batchStart := 0; batchStart < total; batchStart += icmpBatchSize {
		batchSize := min(icmpBatchSize, total-batchStart)
		tracker := newSeqTrackerForBatch(time.Second, &stats, batchStart)
		for offset := 0; offset < batchSize; offset++ {
			sequence := batchStart + offset
			if !tracker.recordSent(sequence, 64) {
				t.Fatalf("record sequence at index %d", sequence)
			}
			if _, _, _, accepted := tracker.recordReply(sequence, time.Duration(sequence%100+1)*time.Millisecond); !accepted {
				t.Fatalf("record response at index %d", sequence)
			}
		}
		if len(tracker.pending) != 0 || len(tracker.completed) != 0 {
			t.Fatalf("tracker retained pending=%d completed=%d entries after draining", len(tracker.pending), len(tracker.completed))
		}
		tracker.finishBatch()
	}
	summary := stats.summary("host", "ICMP")
	if summary.Attempted != total || summary.Received != total || !summary.HasJitter {
		t.Fatalf("large-run summary = attempted %d, received %d, jitter available %t", summary.Attempted, summary.Received, summary.HasJitter)
	}
}

func TestEffectiveICMPIntervalIsPositive(t *testing.T) {
	if got := effectiveICMPInterval(0); got <= 0 {
		t.Fatalf("zero-delay effective interval = %s, want positive", got)
	}
	configured := 2 * time.Second
	if got := effectiveICMPInterval(configured); got != configured {
		t.Fatalf("effective interval = %s, want configured %s", got, configured)
	}
}
