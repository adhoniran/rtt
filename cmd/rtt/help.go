// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"strings"

	"rtt/internal"
)

type helpOption struct {
	aliases      []string
	valueName    string
	description  string
	defaultValue string
}

type helpSection struct {
	title   string
	options []helpOption
}

func registerFlags(set *flag.FlagSet, cfg *internal.AppConfig, stopAfter *string) []helpSection {
	var modes, probe, output, network, information helpSection
	modes.title = "Probe modes"
	probe.title = "Probe parameters"
	output.title = "Output and behavior"
	network.title = "Networking and traceroute"
	information.title = "Help and version"

	registerBoolOption(set, &modes, &cfg.ModeICMP, "Send ICMP Echo probes.", "-I", "--icmp")
	registerBoolOption(set, &modes, &cfg.ModeTCP, "Test a TCP connection to the target.", "-T", "--tcp")
	registerBoolOption(set, &modes, &cfg.ModeUDP, "Send UDP datagrams and wait for a response.", "-U", "--udp")
	registerBoolOption(set, &modes, &cfg.ModeARP, "Send ARP requests to an IPv4 target on the local network.", "-A", "--arp")
	registerBoolOption(set, &modes, &cfg.ModeNDP, "Probe an IPv6 neighbor on the local link.", "-N", "--ndp")

	registerIntOption(set, &probe, &cfg.Count, "N", "Number of probes (0 = unlimited).", 5, "-c", "--count")
	registerIntOption(set, &probe, &cfg.Delay, "SECONDS", "Interval between probes.", 2, "-d", "--delay")
	registerIntOption(set, &probe, &cfg.Timeout, "MS", "Response timeout in milliseconds.", 2000, "-w", "--timeout")
	registerIntOption(set, &probe, &cfg.TTL, "N", "TTL/hop limit for ICMP, TCP, and UDP probes (not ARP/NDP or traceroute).", 64, "-t", "--ttl")
	registerIntOption(set, &probe, &cfg.Port, "PORT", "Destination port for TCP or UDP probes; required in those modes.", 0, "-p", "--port")
	registerIntOption(set, &probe, &cfg.Size, "BYTES", "ICMP echo data size or generic UDP payload size, in bytes.", 56, "-s", "--size")
	registerStringOption(set, &probe, &cfg.Interface, "INTERFACE", "Select the source network interface; traceroute binds probes to it.", "-i", "--interface")
	registerStringOption(set, &probe, &cfg.Payload, "TEXT", "Custom payload for TCP or UDP probes.", "-P", "--payload")

	registerBoolOption(set, &output, &cfg.Numeric, "Display the target using its resolved IP address.", "-n", "--numeric")
	registerBoolOption(set, &output, &cfg.Timestamp, "Prefix each result with the time (HH:MM:SS.mmm).", "-D", "--timestamp")
	registerBoolOption(set, &output, &cfg.Beep, "Play a sound when a probe succeeds or fails.", "-a", "--beep")
	registerBoolOption(set, &output, &cfg.Jitter, "Include the mean absolute RTT change between successful probes in sequence order.", "-j", "--jitter")
	registerStringOption(set, &output, stopAfter, "N|Ns", "Stop after N responses or after N seconds (e.g. 5 or 30s).", "-S", "--stop-after")
	registerBoolOption(set, &output, &cfg.Cisco, "Use compact output (! = reply, . = no reply, ? = unconfirmed NDP, C = cached NDP entry in blue, E = operational error; error details go to stderr); incompatible with --timestamp.", "-C", "--cisco")

	registerBoolOption(set, &network, &cfg.MTU, "Enable Path MTU Discovery (PMTUD) when supported.", "-m", "--mtu")
	registerBoolOption(set, &network, &cfg.Route, "Run traceroute instead of regular probes.", "-r", "--route")
	registerIntOption(set, &network, &cfg.MaxHops, "HOPS", "Maximum number of traceroute hops; valid only with --route.", 30, "--max-hops", "--maxhops")
	registerBoolOption(set, &network, &cfg.IPv4, "Force IPv4.", "-4", "--ipv4")
	registerBoolOption(set, &network, &cfg.IPv6, "Force IPv6; supported for ICMP, TCP, UDP, NDP, and traceroute (ARP is IPv4-only).", "-6", "--ipv6")

	registerBoolOption(set, &information, &cfg.Version, "Display version and license information.", "-v", "--version")
	information.options = append(information.options, helpOption{
		aliases:     []string{"-h", "-help", "--help"},
		description: "Display this help.",
	})

	return []helpSection{modes, probe, output, network, information}
}

func registerBoolOption(set *flag.FlagSet, section *helpSection, target *bool, description string, aliases ...string) {
	for _, alias := range aliases {
		set.BoolVar(target, flagName(alias), false, description)
	}
	addHelpOption(set, section, aliases, "", description, false)
}

func registerIntOption(set *flag.FlagSet, section *helpSection, target *int, valueName, description string, defaultValue int, aliases ...string) {
	for _, alias := range aliases {
		set.IntVar(target, flagName(alias), defaultValue, description)
	}
	addHelpOption(set, section, aliases, valueName, description, true)
}

func registerStringOption(set *flag.FlagSet, section *helpSection, target *string, valueName, description string, aliases ...string) {
	for _, alias := range aliases {
		set.StringVar(target, flagName(alias), "", description)
	}
	addHelpOption(set, section, aliases, valueName, description, true)
}

func addHelpOption(set *flag.FlagSet, section *helpSection, aliases []string, valueName, description string, showDefault bool) {
	option := helpOption{
		aliases:     append([]string(nil), aliases...),
		valueName:   valueName,
		description: description,
	}
	if showDefault && len(aliases) > 0 {
		option.defaultValue = set.Lookup(flagName(aliases[0])).DefValue
	}
	section.options = append(section.options, option)
}

func flagName(alias string) string {
	return strings.TrimLeft(alias, "-")
}

func formatHelp(sections []helpSection) string {
	lines := []string{
		"RTT — connectivity and latency measurement tool",
		"Usage: rtt [options] <IP/hostname>",
		"",
		"Specify the target IP address or hostname. The default mode is ICMP.",
	}

	for _, section := range sections {
		lines = append(lines, "", section.title+":")
		width := 0
		for _, option := range section.options {
			if labelWidth := len(optionLabel(option)); labelWidth > width {
				width = labelWidth
			}
		}
		for _, option := range section.options {
			description := option.description
			if option.defaultValue != "" {
				description = strings.TrimSuffix(description, ".")
				description += fmt.Sprintf(" (default: %s).", option.defaultValue)
			}
			lines = append(lines, fmt.Sprintf("  %-*s  %s", width, optionLabel(option), description))
		}
	}

	lines = append(lines,
		"",
		"Notes:",
		"  Options may appear before or after the target.",
		"  Traceroute supports IPv4 and IPv6, sends three probes per hop, and selects the implementation based on the operating system.",
		"  Traceroute applies --interface on Linux, macOS, and Windows; IPv6 link-local targets require a zone or --interface, and both must identify the same interface.",
		"  --route cannot be combined with --icmp, --tcp, --udp, --arp, or --ndp.",
		"  With --route, --count, --delay, --size, --ttl, --port, --payload, --mtu, --beep, --jitter, --cisco, and --timestamp are unsupported.",
		"  Traceroute accepts --ipv4/--ipv6, --interface, --timeout, --max-hops, --numeric, and duration-form --stop-after (for example, 30s).",
		"  --max-hops is valid only with --route. For regular probes, --port and --payload apply only to TCP/UDP; --size applies to ICMP or generic UDP without custom or built-in payloads.",
		"  --ttl and --mtu apply only to ICMP/TCP/UDP, not ARP, NDP, or traceroute. --count and response-count --stop-after may be combined; whichever limit is reached first ends probing.",
		"  ARP supports IPv4 only.",
		"  NDP supports IPv6 neighbors on the local link only; link-local targets require --interface or an address zone.",
		"  Linux and Windows ARP/NDP use kernel-managed neighbor discovery without raw sockets; macOS ARP/NDP use raw sockets and may require elevated privileges.",
		"  Per-probe sizes show ICMP/ARP/NDP message bytes or TCP/UDP application payload bytes when available; IP and link-layer headers are excluded.",
		"  TCP/UDP sizes count bytes accepted by the local write and do not confirm delivery; their transport headers are excluded.",
		"  Linux and Windows ARP/NDP message sizes are omitted because the OS constructs the neighbor-discovery messages.",
		"  An NDP timeout is unconfirmed: no fresh confirmation was observed, and it does not mean the target is offline.",
		"  Linux neighbor notifications, Windows neighbor-table changes, and solicited macOS Neighbor Advertisements cannot be uniquely tied to this probe; they are reported as unconfirmed evidence, without RTT or received count.",
		"  A matching macOS Neighbor Advertisement without a Target Link-Layer Address is not successful and is reported as missing link-layer address.",
		"  Try another local IPv6 neighbor or wait for an existing cache entry to expire; its lifetime varies by OS/network settings, with no fixed wait.",
		"  When Linux or Windows can identify a cache entry without a fresh NDP confirmation, the result is marked [CACHE] in blue with the MAC; it has no RTT and is not counted as received.",
		"  [CACHE] reports only an observed neighbor-table entry after timeout; it does not identify why no fresh confirmation arrived. Uncorrelated evidence is not [CACHE]. macOS does not infer cache status.",
		"  Kernel-managed ARP and Windows NDP may use existing cache entries; their RTT is not necessarily a fresh link-layer exchange.",
		"",
		"Examples:",
		"  rtt example.com",
		"  rtt example.com --tcp --port 443 --count 3",
		"  rtt example.com --udp --port 53",
		"  rtt 192.168.1.1 --arp",
		"  rtt 2001:db8::10 --ndp --interface eth0",
		"  rtt example.com --route --max-hops 20",
		"  rtt 'fe80::1%eth0' --route --interface eth0",
	)
	return strings.Join(lines, "\n") + "\n"
}

func optionLabel(option helpOption) string {
	aliases := make([]string, len(option.aliases))
	for i, alias := range option.aliases {
		aliases[i] = alias
		if option.valueName != "" {
			aliases[i] += " " + option.valueName
		}
	}
	return strings.Join(aliases, ", ")
}

func printHelp(writer io.Writer, sections []helpSection) {
	if _, err := io.WriteString(writer, formatHelp(sections)); err != nil {
		log.Printf("Unable to display help: %v", err)
	}
}
