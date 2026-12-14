// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"rtt/internal"

	"github.com/fatih/color"
)

type consoleReporter struct {
	cfg                     *internal.AppConfig
	stdout                  io.Writer
	stderr                  io.Writer
	mu                      sync.Mutex
	ndpUnconfirmedHintShown bool
}

func newConsoleReporter(cfg *internal.AppConfig, stdout, stderr io.Writer) *consoleReporter {
	return &consoleReporter{cfg: cfg, stdout: stdout, stderr: stderr}
}

func (r *consoleReporter) ReportProbe(event internal.ProbeEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch event.Kind {
	case internal.ProbeStarted:
		r.printStart(event)
	case internal.ProbeResult:
		r.printResult(event)
	case internal.ProbeDiagnostic:
		if event.Err != nil {
			_, _ = fmt.Fprintf(r.stderr, "Error: %v\n", event.Err)
		}
	case internal.ProbeFinished:
		r.printSummary(event.Summary)
	}
}

func (r *consoleReporter) ReportRoute(event internal.RouteEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch event.Kind {
	case internal.RouteStarted:
		_, _ = fmt.Fprintf(r.stdout, "Traceroute to %s, %d hops max (%s)\n", event.Target, event.MaxHops, event.Description)
	case internal.RouteHop:
		_, _ = fmt.Fprintln(r.stdout, formatRouteHop(r.cfg, event))
	case internal.RouteReached:
		_, _ = color.New(color.FgGreen).Fprintln(r.stdout, "Reached destination")
	case internal.RouteCancelled:
		_, _ = fmt.Fprintln(r.stdout, "Traceroute cancelled.")
	}
}

func formatRouteHop(cfg *internal.AppConfig, event internal.RouteEvent) string {
	probeResults := make([]string, 0, len(event.Probes))
	responseColors := []color.Attribute{color.FgCyan, color.FgYellow, color.FgMagenta}
	responseColorIndex := 0
	cache := make(map[string]string)

	for _, probe := range event.Probes {
		if probe.Err != nil {
			if probe.Timeout {
				probeResults = append(probeResults, "*")
			} else {
				probeResults = append(probeResults, "! ("+sanitizeTerminalText(probe.Err.Error())+")")
			}
			continue
		}
		if probe.Address == "" {
			probeResults = append(probeResults, "*")
			continue
		}

		displayAddress, ok := cache[probe.Address]
		if !ok {
			displayAddress = routeDisplayAddress(cfg, probe.Address)
			cache[probe.Address] = displayAddress
		}
		if event.MeasureTime {
			displayAddress += " " + internal.FormatDuration(probe.RTT)
		} else {
			displayAddress += " reply"
		}
		response := color.New(responseColors[responseColorIndex%len(responseColors)])
		displayAddress = response.Sprint(displayAddress)
		responseColorIndex++
		probeResults = append(probeResults, displayAddress)
	}
	return fmt.Sprintf("%2d  %s", event.Hop, strings.Join(probeResults, "  "))
}

func routeDisplayAddress(cfg *internal.AppConfig, address string) string {
	displayAddress := address
	if !cfg.Numeric {
		if names, err := net.LookupAddr(address); err == nil && len(names) > 0 {
			name := sanitizeTerminalText(names[0])
			if name != "" {
				displayAddress = fmt.Sprintf("%s (%s)", name, address)
			}
		}
	}
	return displayAddress
}

func sanitizeTerminalText(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, value)
}

func (r *consoleReporter) printStart(event internal.ProbeEvent) {
	switch event.Protocol {
	case "ICMP":
		_, _ = fmt.Fprintf(r.stdout, "PING %s (%s):\n", event.Target, event.Address)
	case "TCP", "UDP":
		_, _ = fmt.Fprintf(r.stdout, "Starting %s test to %s\n", event.Protocol, net.JoinHostPort(event.Target, fmt.Sprint(event.Port)))
	case "ARP":
		_, _ = fmt.Fprintf(r.stdout, "ARPPING %s (%s) from %s %s\n", event.Target, event.Address, event.SourceIP, event.Interface)
	case "NDP":
		_, _ = fmt.Fprintf(r.stdout, "NDPPING %s from %s on %s\n", event.Target, event.SourceIP, event.Interface)
	}
}

func (r *consoleReporter) printResult(event internal.ProbeEvent) {
	if r.cfg.Cisco {
		mark := color.New(color.FgRed)
		symbol := "."
		switch {
		case event.Success:
			symbol = "!"
			mark = color.New(color.FgGreen)
			if event.Duplicate {
				mark = color.New(color.FgYellow)
			}
		case event.Protocol == "NDP" && event.Outcome == "response unconfirmed" && event.CacheEntry:
			symbol = "C"
			mark = color.New(color.FgBlue)
		case event.Protocol == "NDP" && isUnconfirmedNDPOutcome(event.Outcome):
			symbol = "?"
			mark = color.New(color.FgYellow)
		case event.Err != nil:
			symbol = "E"
			_, _ = fmt.Fprintf(r.stderr, "Error: [%s] %s seq=%d: %v\n", event.Protocol, event.Target, event.Sequence, event.Err)
		}
		_, _ = mark.Fprint(r.stdout, symbol)
		if event.Protocol == "NDP" && event.Outcome == "response unconfirmed" {
			r.printNDPUnconfirmedHint()
		}
		return
	}

	if r.cfg.Timestamp {
		_, _ = fmt.Fprintf(r.stdout, "[%s] ", time.Now().Format("15:04:05.000"))
	}
	line := formatProbeResult(event.Target, event.Protocol, event.Sequence, event.Outcome)
	switch event.Outcome {
	case "reply", "connected", "response", "payload send error":
		line += " time=" + internal.FormatDuration(event.RTT)
	case "neighbor response":
		if event.MAC != "" {
			line += fmt.Sprintf(" from [%s]", event.MAC)
		}
		line += " time=" + internal.FormatDuration(event.RTT)
		line += " (observed; not exclusive causality)"
	case "response unconfirmed":
		if event.CacheEntry {
			line += " [CACHE]"
			if event.MAC != "" {
				line += fmt.Sprintf(" from [%s]", event.MAC)
			}
		}
		line += " (no fresh NDP confirmation before timeout; reachability unknown)"
	case "neighbor evidence unconfirmed":
		if event.MAC != "" {
			line += fmt.Sprintf(" from [%s]", event.MAC)
		}
		line += " (observed neighbor evidence cannot be correlated to this probe; no RTT or received count)"
	case "advertisement missing link-layer address":
		line += " (Neighbor Advertisement omitted the target link-layer address; no RTT or received count)"
	case "advertisement invalid link-layer address":
		line += " (Neighbor Advertisement had an invalid target link-layer address; no RTT or received count)"
	}
	if event.SizeKnown {
		line += fmt.Sprintf(" size=%dB (%s)", event.SizeBytes, event.SizeKind)
	}
	if event.Err != nil {
		line += ": " + event.Err.Error()
	}

	style := color.New(color.FgRed)
	if event.Protocol == "NDP" && event.Outcome == "response unconfirmed" && event.CacheEntry {
		style = color.New(color.FgBlue)
	} else if event.Protocol == "NDP" && isUnconfirmedNDPOutcome(event.Outcome) {
		style = color.New(color.FgYellow)
	} else if event.Success {
		style = color.New(color.FgGreen)
		if event.Duplicate {
			style = color.New(color.FgYellow)
			line += " (DUP!)"
		}
	}
	_, _ = style.Fprintln(r.stdout, line)
	if event.Protocol == "NDP" && event.Outcome == "response unconfirmed" {
		r.printNDPUnconfirmedHint()
	}
}

func isUnconfirmedNDPOutcome(outcome string) bool {
	return outcome == "response unconfirmed" || outcome == "neighbor evidence unconfirmed" || outcome == "advertisement missing link-layer address" || outcome == "advertisement invalid link-layer address"
}

func (r *consoleReporter) printNDPUnconfirmedHint() {
	if r.ndpUnconfirmedHintShown {
		return
	}
	r.ndpUnconfirmedHintShown = true
	writer := r.stdout
	if r.cfg.Cisco {
		writer = r.stderr
	}
	_, _ = fmt.Fprintln(writer, "NDP guidance: try another local IPv6 neighbor, or wait for an existing neighbor-cache entry to expire; its lifetime depends on OS and network settings, so there is no fixed wait time.")
}

func (r *consoleReporter) printSummary(summary internal.ProbeSummary) {
	_, _ = fmt.Fprintf(r.stdout, "\n--- %s %s statistics ---\n", summary.Target, summary.Protocol)
	_, _ = fmt.Fprintf(r.stdout, "Probes attempted: %d\n", summary.Attempted)
	_, _ = fmt.Fprintf(r.stdout, "Probes received: %d\n", summary.Received)

	loss := 0.0
	if summary.Attempted > 0 && summary.Received < summary.Attempted {
		loss = float64(summary.Attempted-summary.Received) / float64(summary.Attempted) * 100
	}
	style := color.New(color.FgGreen)
	if loss > 0 {
		style = color.New(color.FgRed)
	}
	_, _ = style.Fprintf(r.stdout, "Probe loss: %.1f%%\n", loss)

	if summary.HasRTT {
		_, _ = fmt.Fprintf(r.stdout, "RTT min/avg/max/stddev: %s/%s/%s/%s\n",
			internal.FormatDuration(summary.MinRTT), internal.FormatDuration(summary.AvgRTT),
			internal.FormatDuration(summary.MaxRTT), internal.FormatDuration(summary.StdDevRTT))
		if r.cfg.Jitter && summary.HasJitter {
			_, _ = fmt.Fprintf(r.stdout, "Jitter (mean absolute RTT change in probe sequence order): %s\n", internal.FormatDuration(summary.Jitter))
		}
	}
}

func formatProbeResult(host, protocol string, sequence int, result string) string {
	return fmt.Sprintf("[%s] %s seq=%d %s", protocol, host, sequence, result)
}
