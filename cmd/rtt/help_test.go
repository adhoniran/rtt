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
			"Linux and Windows ARP/NDP message sizes are omitted because the OS constructs the neighbor-discovery messages.",
			"An NDP timeout is unconfirmed: no fresh confirmation was observed, and it does not mean the target is offline.",
			"Linux neighbor notifications, Windows neighbor-table changes, and solicited macOS Neighbor Advertisements cannot be uniquely tied to this probe; they are reported as unconfirmed evidence, without RTT or received count.",
			"A matching macOS Neighbor Advertisement without a Target Link-Layer Address is not successful and is reported as missing link-layer address.",
			"Try another local IPv6 neighbor or wait for an existing cache entry to expire; its lifetime varies by OS/network settings, with no fixed wait.",
			"When Linux or Windows can identify a cache entry without a fresh NDP confirmation, the result is marked [CACHE] in blue with the MAC",
			"[CACHE] reports only an observed neighbor-table entry after timeout; it does not identify why no fresh confirmation arrived. Uncorrelated evidence is not [CACHE]. macOS does not infer cache status.",
			"Kernel-managed ARP and Windows NDP may use existing cache entries; their RTT is not necessarily a fresh link-layer exchange.",
			"Linux and Windows ARP/NDP use kernel-managed neighbor discovery without raw sockets; macOS ARP/NDP use raw sockets",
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
