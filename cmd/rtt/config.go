// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"fmt"
	"net"
	"strings"

	"rtt/internal"
)

const (
	maxProbeCount         = 1_000_000
	maxProbeDelaySeconds  = 86_400
	maxProbeTimeoutMillis = 86_400_000
	maxProbePayloadSize   = 65_507
	maxRouteHops          = 255
)

func validateConfig(cfg *internal.AppConfig, providedFlags map[string]bool, stopAfterDuration bool) error {
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	if cfg.Count < 0 || cfg.Count > maxProbeCount {
		return fmt.Errorf("Count must be between 0 and %d (0 means unlimited)", maxProbeCount)
	}
	if cfg.Delay < 0 || cfg.Delay > maxProbeDelaySeconds {
		return fmt.Errorf("Delay must be between 0 and %d seconds", maxProbeDelaySeconds)
	}
	if cfg.Timeout < 1 || cfg.Timeout > maxProbeTimeoutMillis {
		return fmt.Errorf("Timeout must be between 1 and %d milliseconds", maxProbeTimeoutMillis)
	}
	if cfg.TTL < 1 || cfg.TTL > 255 {
		return fmt.Errorf("TTL must be between 1 and 255")
	}
	if cfg.Port < 0 || cfg.Port > 65_535 {
		return fmt.Errorf("Port must be between 1 and 65535 for TCP/UDP, or 0 when unused")
	}
	if cfg.Size < 1 || cfg.Size > maxProbePayloadSize {
		return fmt.Errorf("Size must be between 1 and %d bytes", maxProbePayloadSize)
	}
	if cfg.MaxHops < 1 || cfg.MaxHops > maxRouteHops {
		return fmt.Errorf("Maximum hops must be between 1 and %d", maxRouteHops)
	}
	if cfg.StopAfter < 0 || cfg.StopAfter > maxProbeCount {
		return fmt.Errorf("Stop-after response count must be between 0 and %d", maxProbeCount)
	}
	if cfg.StopAfterSeconds < 0 || cfg.StopAfterSeconds > maxProbeDelaySeconds {
		return fmt.Errorf("Stop-after duration must be between 0 and %d seconds", maxProbeDelaySeconds)
	}

	modes := 0
	for _, enabled := range []bool{cfg.ModeICMP, cfg.ModeTCP, cfg.ModeUDP, cfg.ModeARP, cfg.ModeNDP} {
		if enabled {
			modes++
		}
	}
	if modes > 1 {
		return fmt.Errorf("Multiple modes (-I, -T, -U, -A, -N) specified. Use only one")
	}
	if cfg.Route && hasProvidedFlag(providedFlags, "I", "icmp", "T", "tcp", "U", "udp", "A", "arp", "N", "ndp") {
		return fmt.Errorf("Traceroute cannot be combined with an explicit probe mode")
	}
	if modes == 0 {
		cfg.ModeICMP = true
	}
	if (cfg.ModeTCP || cfg.ModeUDP) && cfg.Port == 0 {
		return fmt.Errorf("TCP/UDP modes require a target port (-p)")
	}
	if cfg.IPv4 && cfg.IPv6 {
		return fmt.Errorf("Cannot specify both -4 and -6")
	}
	if cfg.ModeARP && cfg.IPv6 {
		return fmt.Errorf("ARP mode supports IPv4 only")
	}
	if cfg.ModeNDP && cfg.IPv4 {
		return fmt.Errorf("NDP mode supports IPv6 only")
	}
	if cfg.Cisco && cfg.Timestamp {
		return fmt.Errorf("Cisco mode (-C) is incompatible with Timestamp (-D)")
	}
	if err := validateOptionCompatibility(cfg, providedFlags, stopAfterDuration); err != nil {
		return err
	}
	if cfg.Interface != "" {
		if _, err := net.InterfaceByName(cfg.Interface); err != nil {
			return fmt.Errorf("Interface '%s' not found or unavailable (%w)", cfg.Interface, err)
		}
	}
	return nil
}

func validateOptionCompatibility(cfg *internal.AppConfig, providedFlags map[string]bool, stopAfterDuration bool) error {
	if cfg.Route {
		unsupported := []struct {
			name    string
			aliases []string
		}{
			{name: "--count", aliases: []string{"c", "count"}},
			{name: "--delay", aliases: []string{"d", "delay"}},
			{name: "--size", aliases: []string{"s", "size"}},
			{name: "--ttl", aliases: []string{"t", "ttl"}},
			{name: "--port", aliases: []string{"p", "port"}},
			{name: "--payload", aliases: []string{"P", "payload"}},
			{name: "--mtu", aliases: []string{"m", "mtu"}},
			{name: "--beep", aliases: []string{"a", "beep"}},
			{name: "--jitter", aliases: []string{"j", "jitter"}},
			{name: "--cisco", aliases: []string{"C", "cisco"}},
			{name: "--timestamp", aliases: []string{"D", "timestamp"}},
		}
		for _, option := range unsupported {
			if hasProvidedFlag(providedFlags, option.aliases...) {
				return fmt.Errorf("%s is not supported with --route", option.name)
			}
		}
		if hasProvidedFlag(providedFlags, "S", "stop-after") && !stopAfterDuration {
			return fmt.Errorf("--route supports only the duration form of --stop-after (for example, --stop-after 30s)")
		}
		return nil
	}

	if hasProvidedFlag(providedFlags, "max-hops", "maxhops") {
		return fmt.Errorf("--max-hops is only supported with --route")
	}

	if hasProvidedFlag(providedFlags, "p", "port") && !cfg.ModeTCP && !cfg.ModeUDP {
		return fmt.Errorf("--port is only supported with --tcp or --udp")
	}
	if hasProvidedFlag(providedFlags, "P", "payload") && !cfg.ModeTCP && !cfg.ModeUDP {
		return fmt.Errorf("--payload is only supported with --tcp or --udp")
	}
	if hasProvidedFlag(providedFlags, "s", "size") {
		switch {
		case cfg.ModeICMP:
		case cfg.ModeUDP:
			if hasProvidedFlag(providedFlags, "P", "payload") || len(internal.GetPayload("udp", cfg.Port, "")) > 0 {
				return fmt.Errorf("--size is ineffective with a custom or built-in UDP payload")
			}
		default:
			return fmt.Errorf("--size is only supported with --icmp or generic --udp probes")
		}
	}
	if hasProvidedFlag(providedFlags, "t", "ttl") && !(cfg.ModeICMP || cfg.ModeTCP || cfg.ModeUDP) {
		return fmt.Errorf("--ttl is only supported with --icmp, --tcp, or --udp")
	}
	if hasProvidedFlag(providedFlags, "m", "mtu") && !(cfg.ModeICMP || cfg.ModeTCP || cfg.ModeUDP) {
		return fmt.Errorf("--mtu is only supported with --icmp, --tcp, or --udp")
	}
	return nil
}

func hasProvidedFlag(providedFlags map[string]bool, aliases ...string) bool {
	for _, alias := range aliases {
		if providedFlags[strings.TrimLeft(alias, "-")] {
			return true
		}
	}
	return false
}

func explicitlySetFlags(set *flag.FlagSet) map[string]bool {
	providedFlags := make(map[string]bool)
	set.Visit(func(option *flag.Flag) {
		providedFlags[option.Name] = true
	})
	return providedFlags
}
