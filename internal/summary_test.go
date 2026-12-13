package internal

import (
	"math"
	"net"
	"testing"
	"time"
)

func TestFormatDurationUsesTwoDecimalMilliseconds(t *testing.T) {
	for duration, expected := range map[time.Duration]string{
		39*time.Millisecond + 622512*time.Nanosecond: "39.62ms",
		10 * time.Millisecond:                        "10.00ms",
		500 * time.Microsecond:                       "0.50ms",
	} {
		if got := formatDuration(duration); got != expected {
			t.Errorf("formatDuration(%v) = %q, want %q", duration, got, expected)
		}
	}
}

func TestMeanRTTVariationUsesMeanAbsoluteChange(t *testing.T) {
	got, available := meanRTTVariation([]time.Duration{10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond})
	if !available || got != 15*time.Millisecond {
		t.Fatalf("meanRTTVariation() = %s (available=%t), want 15.00ms (available)", formatDuration(got), available)
	}
}

func TestFormatProbeTargetIncludesResolvedAddressWithoutRepeatingLiterals(t *testing.T) {
	for _, test := range []struct {
		host string
		ip   string
		want string
	}{
		{"dns.google", "2001:4860:4860::8844", "dns.google (2001:4860:4860::8844)"},
		{"dns.google:53", "8.8.8.8", "dns.google:53 (8.8.8.8)"},
		{"127.0.0.1:53", "127.0.0.1", "127.0.0.1:53"},
		{"[::1]:53", "::1", "[::1]:53"},
		{"fe80::1%eth0", "fe80::1", "fe80::1%eth0"},
	} {
		if got := formatProbeTarget(test.host, test.ip); got != test.want {
			t.Errorf("formatProbeTarget(%q, %q) = %q, want %q", test.host, test.ip, got, test.want)
		}
	}

	tcpAddr := &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}
	if got := formatProbeTargetFromAddr("dns.google:53", tcpAddr); got != "dns.google:53 (8.8.8.8)" {
		t.Errorf("formatProbeTargetFromAddr() = %q, want %q", got, "dns.google:53 (8.8.8.8)")
	}
}

func TestSummarizeDurationsCalculatesRTTAndJitter(t *testing.T) {
	durations := []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond}

	withoutJitter := SummarizeDurations(&AppConfig{}, "localhost", "TCP", 4, durations)
	if withoutJitter.Attempted != 4 || withoutJitter.Received != 3 {
		t.Fatalf("probe counts = %d/%d, want 4/3", withoutJitter.Received, withoutJitter.Attempted)
	}
	if !withoutJitter.HasRTT || withoutJitter.MinRTT != durations[0] || withoutJitter.MaxRTT != durations[2] {
		t.Fatalf("RTT bounds = %v/%v (available=%t), want %v/%v (available)", withoutJitter.MinRTT, withoutJitter.MaxRTT, withoutJitter.HasRTT, durations[0], durations[2])
	}
	if withoutJitter.AvgRTT != 20*time.Millisecond || formatDuration(withoutJitter.StdDevRTT) != "8.16ms" {
		t.Fatalf("RTT average/stddev = %s/%s, want 20.00ms/8.16ms", formatDuration(withoutJitter.AvgRTT), formatDuration(withoutJitter.StdDevRTT))
	}
	if withoutJitter.HasJitter {
		t.Fatal("jitter was calculated while disabled")
	}

	withJitter := SummarizeDurations(&AppConfig{Jitter: true}, "localhost", "TCP", 3, durations)
	if !withJitter.HasJitter || withJitter.Jitter != 10*time.Millisecond {
		t.Fatalf("jitter = %s (available=%t), want 10.00ms (available)", formatDuration(withJitter.Jitter), withJitter.HasJitter)
	}
}

func TestSummarizeDurationsHandlesNoResponsesAndSingleResponse(t *testing.T) {
	noResponses := SummarizeDurations(&AppConfig{Jitter: true}, "localhost", "UDP", 3, nil)
	if noResponses.Received != 0 || noResponses.HasRTT || noResponses.HasJitter {
		t.Fatalf("empty summary = %+v, want no received probes or statistics", noResponses)
	}

	singleResponse := SummarizeDurations(&AppConfig{Jitter: true}, "localhost", "UDP", 1, []time.Duration{15 * time.Millisecond})
	if singleResponse.Received != 1 || !singleResponse.HasRTT || singleResponse.HasJitter {
		t.Fatalf("single-response summary = %+v, want RTT but no jitter", singleResponse)
	}
}

func TestProbeStatsMatchesBatchStatistics(t *testing.T) {
	for _, test := range []struct {
		name      string
		durations []time.Duration
		lost      int
		jitter    bool
	}{
		{name: "empty", lost: 3, jitter: true},
		{name: "single", durations: []time.Duration{15 * time.Millisecond}, jitter: true},
		{name: "multiple with loss", durations: []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond}, lost: 2, jitter: true},
		{name: "out of order samples", durations: []time.Duration{10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond}, jitter: true},
		{name: "jitter disabled", durations: []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, jitter: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			stats := newProbeStats(test.jitter)
			for range len(test.durations) + test.lost {
				stats.recordAttempt()
			}
			for _, duration := range test.durations {
				stats.recordSuccess(duration)
			}

			got := stats.summary("target", "TEST")
			want := referenceSummary(test.durations, len(test.durations)+test.lost, test.jitter)
			if got.Attempted != want.Attempted || got.Received != want.Received || got.HasRTT != want.HasRTT || got.HasJitter != want.HasJitter {
				t.Fatalf("summary availability/counts = %+v, want %+v", got, want)
			}
			if got.MinRTT != want.MinRTT || got.AvgRTT != want.AvgRTT || got.MaxRTT != want.MaxRTT || absDuration(got.StdDevRTT-want.StdDevRTT) > time.Nanosecond || got.Jitter != want.Jitter {
				t.Fatalf("summary metrics = %+v, want %+v", got, want)
			}
		})
	}
}

func referenceSummary(durations []time.Duration, attempted int, jitterEnabled bool) ProbeSummary {
	summary := ProbeSummary{Attempted: attempted, Received: len(durations), HasRTT: len(durations) > 0}
	if len(durations) == 0 {
		return summary
	}

	var total float64
	for i, duration := range durations {
		if i == 0 || duration < summary.MinRTT {
			summary.MinRTT = duration
		}
		if i == 0 || duration > summary.MaxRTT {
			summary.MaxRTT = duration
		}
		total += float64(duration)
	}
	mean := total / float64(len(durations))
	summary.AvgRTT = time.Duration(mean)
	var variance float64
	for _, duration := range durations {
		delta := float64(duration) - mean
		variance += delta * delta
	}
	summary.StdDevRTT = time.Duration(math.Sqrt(variance / float64(len(durations))))
	if jitterEnabled && len(durations) > 1 {
		var jitter float64
		for i := 1; i < len(durations); i++ {
			jitter += math.Abs(float64(durations[i]) - float64(durations[i-1]))
		}
		summary.Jitter = time.Duration(jitter / float64(len(durations)-1))
		summary.HasJitter = true
	}
	return summary
}

func absDuration(duration time.Duration) time.Duration {
	if duration < 0 {
		return -duration
	}
	return duration
}
