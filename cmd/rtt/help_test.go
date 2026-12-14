// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"strings"
	"testing"

	"rtt/internal"
)

func TestCLIHelpOutputIsConsistentAndComplete(t *testing.T) {
	shortHelp := runCLI(t, "-h")
	longHelp := runCLI(t, "--help")
	for _, result := range []cliResult{shortHelp, longHelp} {
		if result.exitCode != 0 {
			t.Fatalf("help exit code = %d, want 0; output:\n%s", result.exitCode, result.output)
		}
		for _, expected := range []string{
			"Usage: rtt [options] <IP/hostname>",
			"Probe modes:",
			"Probe parameters:",
			"Output and behavior:",
			"Networking and traceroute:",
			"Help and version:",
			"-I, --icmp",
			"-T, --tcp",
			"-U, --udp",
			"-A, --arp",
			"-N, --ndp",
			"? = unconfirmed NDP, C = cached NDP entry in blue, E = operational error; error details go to stderr",
			"not ARP/NDP or traceroute",
			"-c N, --count N",
			"--max-hops HOPS, --maxhops HOPS",
			"-h, -help, --help",
			"default: 5",
			"IPv4 and IPv6, sends three probes per hop",
			"Traceroute applies --interface on Linux, macOS, and Windows",
			"--route cannot be combined with --icmp, --tcp, --udp, --arp, or --ndp.",
			"With --route, --count, --delay, --size, --ttl, --port, --payload, --mtu, --beep, --jitter, --cisco, and --timestamp are unsupported.",
			"Traceroute accepts --ipv4/--ipv6, --interface, --timeout, --max-hops, --numeric, and duration-form --stop-after",
			"--max-hops is valid only with --route.",
			"--ttl and --mtu apply only to ICMP/TCP/UDP, not ARP, NDP, or traceroute.",
			"ARP supports IPv4 only.",
			"NDP supports IPv6 neighbors on the local link only;",
			"Per-probe sizes show ICMP/ARP/NDP message bytes or TCP/UDP application payload bytes when available",
			"TCP/UDP sizes count bytes accepted by the local write and do not confirm delivery",
			"ARP message sizes are omitted where the OS constructs the neighbor-discovery messages; NDP reports the size of its Neighbor Solicitation.",
			"An NDP timeout is unconfirmed: no fresh confirmation was observed, and it does not mean the target is offline.",
			"A valid solicited Neighbor Advertisement for the target, received on the selected interface with hop limit 255 and a valid target link-layer address, is counted as a response with RTT.",
			"NDP has no per-probe identifier, so a response is observed after this probe but cannot be proven to have been caused exclusively by it.",
			"A matching Neighbor Advertisement without a valid Target Link-Layer Address is not successful and is reported without RTT or received count.",
			"Try another local IPv6 neighbor or wait for an existing cache entry to expire; its lifetime varies by OS/network settings, with no fixed wait.",
			"Linux and Windows mark [CACHE] only when the same MAC address and neighbor state are observed both before and after the probe; it has no RTT and is not counted as received.",
			"New or changed neighbor-table evidence is unconfirmed, without RTT or [CACHE]. macOS does not infer cache status.",
			"NDP uses a raw ICMPv6 socket on all platforms and may require elevated privileges.",
			"ARP uses kernel-managed neighbor discovery on Linux and Windows; macOS ARP uses a raw layer-2 socket. NDP uses a raw ICMPv6 socket on all platforms and may require elevated privileges.",
			"rtt 2001:db8::10 --ndp --interface eth0",
			"rtt example.com --route --max-hops 20",
			"rtt 'fe80::1%eth0' --route --interface eth0",
		} {
			if !strings.Contains(result.output, expected) {
				t.Errorf("help output missing %q:\n%s", expected, result.output)
			}
		}
		if strings.Contains(result.output, "Usage of ") || strings.Contains(result.output, "Record Route") {
			t.Errorf("help contains outdated or default flag output:\n%s", result.output)
		}
		if got := strings.Count(result.output, "-I, --icmp"); got != 1 {
			t.Errorf("ICMP option appears %d times, want one grouped entry", got)
		}
	}
	if shortHelp.output != longHelp.output {
		t.Errorf("-h and --help differ:\n-h:\n%s\n--help:\n%s", shortHelp.output, longHelp.output)
	}
}

func TestHelpIncludesEveryRegisteredFlag(t *testing.T) {
	set := flag.NewFlagSet("rtt", flag.ContinueOnError)
	cfg := &internal.AppConfig{}
	var stopAfter string
	sections := registerFlags(set, cfg, &stopAfter)

	documented := make(map[string]bool)
	for _, section := range sections {
		for _, option := range section.options {
			for _, alias := range option.aliases {
				name := flagName(alias)
				if set.Lookup(name) != nil {
					documented[name] = true
				}
			}
		}
	}
	set.VisitAll(func(flag *flag.Flag) {
		if !documented[flag.Name] {
			t.Errorf("registered flag --%s is missing from help metadata", flag.Name)
		}
	})
}

func TestMaxHopsFlagSupportsCanonicalAndLegacyNames(t *testing.T) {
	for _, name := range []string{"--max-hops", "--maxhops"} {
		t.Run(name, func(t *testing.T) {
			set := flag.NewFlagSet("rtt", flag.ContinueOnError)
			cfg := &internal.AppConfig{}
			var stopAfter string
			registerFlags(set, cfg, &stopAfter)
			if err := set.Parse([]string{name, "12"}); err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			if cfg.MaxHops != 12 {
				t.Errorf("MaxHops = %d, want 12", cfg.MaxHops)
			}
		})
	}
}
