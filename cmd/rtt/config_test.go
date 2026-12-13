// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"strings"
	"testing"

	"rtt/internal"
)

func TestValidateConfigRejectsOutOfRangeValues(t *testing.T) {
	tests := []struct {
		name string
		edit func(*internal.AppConfig)
		want string
	}{
		{name: "negative count", edit: func(cfg *internal.AppConfig) { cfg.Count = -1 }, want: "Count must be"},
		{name: "excessive count", edit: func(cfg *internal.AppConfig) { cfg.Count = maxProbeCount + 1 }, want: "Count must be"},
		{name: "negative delay", edit: func(cfg *internal.AppConfig) { cfg.Delay = -1 }, want: "Delay must be"},
		{name: "excessive delay", edit: func(cfg *internal.AppConfig) { cfg.Delay = maxProbeDelaySeconds + 1 }, want: "Delay must be"},
		{name: "zero timeout", edit: func(cfg *internal.AppConfig) { cfg.Timeout = 0 }, want: "Timeout must be"},
		{name: "excessive timeout", edit: func(cfg *internal.AppConfig) { cfg.Timeout = maxProbeTimeoutMillis + 1 }, want: "Timeout must be"},
		{name: "zero TTL", edit: func(cfg *internal.AppConfig) { cfg.TTL = 0 }, want: "TTL must be"},
		{name: "excessive TTL", edit: func(cfg *internal.AppConfig) { cfg.TTL = 256 }, want: "TTL must be"},
		{name: "negative port", edit: func(cfg *internal.AppConfig) { cfg.Port = -1 }, want: "Port must be"},
		{name: "excessive port", edit: func(cfg *internal.AppConfig) { cfg.Port = 65_536 }, want: "Port must be"},
		{name: "zero payload size", edit: func(cfg *internal.AppConfig) { cfg.Size = 0 }, want: "Size must be"},
		{name: "excessive payload size", edit: func(cfg *internal.AppConfig) { cfg.Size = maxProbePayloadSize + 1 }, want: "Size must be"},
		{name: "zero max hops", edit: func(cfg *internal.AppConfig) { cfg.MaxHops = 0 }, want: "Maximum hops must be"},
		{name: "excessive max hops", edit: func(cfg *internal.AppConfig) { cfg.MaxHops = 256 }, want: "Maximum hops must be"},
		{name: "negative stop count", edit: func(cfg *internal.AppConfig) { cfg.StopAfter = -1 }, want: "Stop-after response count"},
		{name: "negative stop duration", edit: func(cfg *internal.AppConfig) { cfg.StopAfterSeconds = -1 }, want: "Stop-after duration"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validConfig()
			test.edit(cfg)
			if err := validateConfig(cfg, nil, false); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateConfig() error = %v, want text %q", err, test.want)
			}
		})
	}
}

func TestValidateConfigAcceptsDocumentedBounds(t *testing.T) {
	cfg := validConfig()
	cfg.Count = 0
	cfg.Delay = 0
	cfg.Port = 65_535
	cfg.Size = maxProbePayloadSize
	cfg.MaxHops = maxRouteHops
	if err := validateConfig(cfg, nil, false); err != nil {
		t.Fatalf("validateConfig() rejected valid boundary values: %v", err)
	}
	if !cfg.ModeICMP {
		t.Fatal("validateConfig() did not select default ICMP mode")
	}
}

func TestValidateConfigRequiresPortForTCPAndUDP(t *testing.T) {
	for _, mode := range []struct {
		name string
		set  func(*internal.AppConfig)
	}{
		{name: "TCP", set: func(cfg *internal.AppConfig) { cfg.ModeTCP = true }},
		{name: "UDP", set: func(cfg *internal.AppConfig) { cfg.ModeUDP = true }},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cfg := validConfig()
			mode.set(cfg)
			if err := validateConfig(cfg, nil, false); err == nil || !strings.Contains(err.Error(), "target port") {
				t.Fatalf("validateConfig() error = %v, want missing-port error", err)
			}
		})
	}
}

func TestValidateConfigRejectsIncompatibleOptions(t *testing.T) {
	tests := []struct {
		name              string
		mode              func(*internal.AppConfig)
		route             bool
		flags             []string
		stopAfterDuration bool
		want              string
	}{
		{name: "route with explicit ICMP mode", route: true, mode: func(cfg *internal.AppConfig) { cfg.ModeICMP = true }, flags: []string{"icmp"}, want: "explicit probe mode"},
		{name: "route with explicit TCP mode", route: true, mode: func(cfg *internal.AppConfig) { cfg.ModeTCP = true }, flags: []string{"T"}, want: "explicit probe mode"},
		{name: "route with explicit UDP mode", route: true, mode: func(cfg *internal.AppConfig) { cfg.ModeUDP = true }, flags: []string{"udp"}, want: "explicit probe mode"},
		{name: "route with explicit ARP mode", route: true, mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true }, flags: []string{"arp"}, want: "explicit probe mode"},
		{name: "route with explicit NDP mode", route: true, mode: func(cfg *internal.AppConfig) { cfg.ModeNDP = true }, flags: []string{"N"}, want: "explicit probe mode"},
		{name: "route with count", route: true, flags: []string{"count"}, want: "--count is not supported with --route"},
		{name: "route with delay", route: true, flags: []string{"d"}, want: "--delay is not supported with --route"},
		{name: "route with size", route: true, flags: []string{"size"}, want: "--size is not supported with --route"},
		{name: "route with TTL", route: true, flags: []string{"ttl"}, want: "--ttl is not supported with --route"},
		{name: "route with port", route: true, flags: []string{"port"}, want: "--port is not supported with --route"},
		{name: "route with payload", route: true, flags: []string{"P"}, want: "--payload is not supported with --route"},
		{name: "route with MTU", route: true, flags: []string{"m"}, want: "--mtu is not supported with --route"},
		{name: "route with beep", route: true, flags: []string{"beep"}, want: "--beep is not supported with --route"},
		{name: "route with jitter", route: true, flags: []string{"j"}, want: "--jitter is not supported with --route"},
		{name: "route with Cisco output", route: true, flags: []string{"C"}, want: "--cisco is not supported with --route"},
		{name: "route with timestamp", route: true, flags: []string{"timestamp"}, want: "--timestamp is not supported with --route"},
		{name: "route with response-count stop", route: true, flags: []string{"stop-after"}, want: "only the duration form"},
		{name: "max hops without route", flags: []string{"maxhops"}, want: "only supported with --route"},
		{name: "port with default ICMP", flags: []string{"p"}, want: "only supported with --tcp or --udp"},
		{name: "port with ARP", mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true }, flags: []string{"port"}, want: "only supported with --tcp or --udp"},
		{name: "payload with default ICMP", flags: []string{"payload"}, want: "only supported with --tcp or --udp"},
		{name: "size with TCP", mode: func(cfg *internal.AppConfig) { cfg.ModeTCP = true; cfg.Port = 443 }, flags: []string{"size"}, want: "only supported with --icmp or generic --udp"},
		{name: "size with ARP", mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true }, flags: []string{"s"}, want: "only supported with --icmp or generic --udp"},
		{name: "size with NDP", mode: func(cfg *internal.AppConfig) { cfg.ModeNDP = true }, flags: []string{"size"}, want: "only supported with --icmp or generic --udp"},
		{name: "size with custom UDP payload", mode: func(cfg *internal.AppConfig) { cfg.ModeUDP = true; cfg.Port = 9999; cfg.Payload = "custom" }, flags: []string{"size", "payload"}, want: "ineffective with a custom or built-in UDP payload"},
		{name: "size with built-in UDP payload", mode: func(cfg *internal.AppConfig) { cfg.ModeUDP = true; cfg.Port = 53 }, flags: []string{"size"}, want: "ineffective with a custom or built-in UDP payload"},
		{name: "TTL with ARP", mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true }, flags: []string{"t"}, want: "only supported with --icmp, --tcp, or --udp"},
		{name: "TTL with NDP", mode: func(cfg *internal.AppConfig) { cfg.ModeNDP = true }, flags: []string{"ttl"}, want: "only supported with --icmp, --tcp, or --udp"},
		{name: "MTU with ARP", mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true }, flags: []string{"mtu"}, want: "only supported with --icmp, --tcp, or --udp"},
		{name: "MTU with NDP", mode: func(cfg *internal.AppConfig) { cfg.ModeNDP = true }, flags: []string{"m"}, want: "only supported with --icmp, --tcp, or --udp"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Route = test.route
			if test.mode != nil {
				test.mode(cfg)
			}
			providedFlags := make(map[string]bool, len(test.flags))
			for _, name := range test.flags {
				providedFlags[name] = true
			}
			if err := validateConfig(cfg, providedFlags, test.stopAfterDuration); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validateConfig() error = %v, want text %q", err, test.want)
			}
		})
	}
}

func TestValidateConfigAcceptsCompatibleOptionCombinations(t *testing.T) {
	tests := []struct {
		name              string
		mode              func(*internal.AppConfig)
		route             bool
		flags             []string
		stopAfterDuration bool
	}{
		{name: "route defaults", route: true},
		{name: "route with supported options", route: true, flags: []string{"timeout", "max-hops", "numeric", "ipv4"}},
		{name: "route with duration stop", route: true, flags: []string{"stop-after"}, stopAfterDuration: true},
		{name: "ICMP size TTL and MTU", flags: []string{"size", "ttl", "mtu"}},
		{name: "TCP port payload TTL and MTU", mode: func(cfg *internal.AppConfig) { cfg.ModeTCP = true; cfg.Port = 443 }, flags: []string{"port", "payload", "ttl", "mtu"}},
		{name: "generic UDP port size TTL and MTU", mode: func(cfg *internal.AppConfig) { cfg.ModeUDP = true; cfg.Port = 9999 }, flags: []string{"port", "size", "ttl", "mtu"}},
		{name: "UDP built-in payload without explicit size", mode: func(cfg *internal.AppConfig) { cfg.ModeUDP = true; cfg.Port = 53 }, flags: []string{"port"}},
		{name: "ARP with IPv4 family", mode: func(cfg *internal.AppConfig) { cfg.ModeARP = true; cfg.IPv4 = true }, flags: []string{"ipv4"}},
		{name: "NDP with IPv6 family", mode: func(cfg *internal.AppConfig) { cfg.ModeNDP = true; cfg.IPv6 = true }, flags: []string{"ipv6"}},
		{name: "count and response stop together", flags: []string{"count", "stop-after"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Route = test.route
			if test.mode != nil {
				test.mode(cfg)
			}
			providedFlags := make(map[string]bool, len(test.flags))
			for _, name := range test.flags {
				providedFlags[name] = true
			}
			if hasProvidedFlag(providedFlags, "stop-after", "S") && !test.stopAfterDuration {
				cfg.StopAfter = 2
			}
			if err := validateConfig(cfg, providedFlags, test.stopAfterDuration); err != nil {
				t.Fatalf("validateConfig() rejected compatible options: %v", err)
			}
		})
	}
}

func TestExplicitlySetFlagsTracksAliases(t *testing.T) {
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	cfg := &internal.AppConfig{}
	var stopAfter string
	registerFlags(set, cfg, &stopAfter)
	if err := set.Parse([]string{"--count", "5", "--maxhops", "12"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	providedFlags := explicitlySetFlags(set)
	if !providedFlags["count"] || !providedFlags["maxhops"] || providedFlags["c"] || providedFlags["max-hops"] {
		t.Fatalf("explicitlySetFlags() = %#v, want the supplied aliases only", providedFlags)
	}
}

func validConfig() *internal.AppConfig {
	return &internal.AppConfig{
		Count:   5,
		Delay:   2,
		Timeout: 2000,
		TTL:     64,
		Size:    56,
		MaxHops: 30,
	}
}
