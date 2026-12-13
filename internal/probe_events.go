// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import "time"

type ProbeEventKind uint8

const (
	ProbeStarted ProbeEventKind = iota
	ProbeResult
	ProbeDiagnostic
	ProbeFinished
)

type ProbeEvent struct {
	Kind       ProbeEventKind
	Protocol   string
	Target     string
	Address    string
	Port       int
	SourceIP   string
	Interface  string
	Sequence   int
	Outcome    string
	Err        error
	RTT        time.Duration
	SizeBytes  int
	SizeKind   string
	SizeKnown  bool
	MAC        string
	CacheEntry bool
	Success    bool
	Duplicate  bool
	Summary    ProbeSummary
}

type ProbeReporter interface {
	ReportProbe(ProbeEvent)
}

type RouteEventKind uint8

const (
	RouteStarted RouteEventKind = iota
	RouteHop
	RouteReached
	RouteCancelled
)

type RouteProbe struct {
	Address string
	Reached bool
	RTT     time.Duration
	Err     error
	Timeout bool
}

type RouteEvent struct {
	Kind        RouteEventKind
	Target      string
	MaxHops     int
	Description string
	Hop         int
	Probes      []RouteProbe
	MeasureTime bool
}

type RouteReporter interface {
	ReportRoute(RouteEvent)
}

func reportProbe(reporter ProbeReporter, event ProbeEvent) {
	if reporter != nil {
		reporter.ReportProbe(event)
	}
}

func reportRoute(reporter RouteReporter, event RouteEvent) {
	if reporter != nil {
		reporter.ReportRoute(event)
	}
}
