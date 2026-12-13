// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCLIHelperProcess(t *testing.T) {
	rawArgs := os.Getenv("RTT_TEST_ARGS")
	if rawArgs == "" {
		return
	}

	var args []string
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		t.Fatalf("decode CLI arguments: %v", err)
	}
	flag.CommandLine = flag.NewFlagSet("rtt", flag.ContinueOnError)
	os.Args = append([]string{"rtt"}, args...)
	main()
}

func TestCLIStartupAndVersionOutput(t *testing.T) {
	usage := runCLI(t)
	if usage.exitCode != 1 {
		t.Fatalf("no-argument exit code = %d, want 1; output:\n%s", usage.exitCode, usage.output)
	}
	for _, expected := range []string{"RTT ", "Copyright © 2026 Adhoniran Gomes", "Usage: rtt [options] <IP/Hostname>", "Run 'rtt -h' for details."} {
		if !strings.Contains(usage.output, expected) {
			t.Errorf("usage output missing %q:\n%s", expected, usage.output)
		}
	}
	if strings.Contains(usage.output, "License: GPL-3.0-only") {
		t.Errorf("usage output unexpectedly includes license text:\n%s", usage.output)
	}

	version := runCLI(t, "--version")
	if version.exitCode != 0 {
		t.Fatalf("--version exit code = %d, want 0; output:\n%s", version.exitCode, version.output)
	}
	for _, expected := range []string{"RTT ", "Copyright © 2026 Adhoniran Gomes", "License: GPL-3.0-only", "There is NO WARRANTY"} {
		if !strings.Contains(version.output, expected) {
			t.Errorf("version output missing %q:\n%s", expected, version.output)
		}
	}
	if strings.Contains(version.output, "Usage: rtt") {
		t.Errorf("version output unexpectedly includes usage:\n%s", version.output)
	}
}

func TestCLIRejectsInvalidOptionCombinations(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "version with other option", args: []string{"--version", "--tcp"}, want: "Version flag"},
		{name: "TCP without port", args: []string{"127.0.0.1", "--tcp"}, want: "TCP/UDP modes require a target port"},
		{name: "multiple protocols", args: []string{"127.0.0.1", "--tcp", "--udp", "--port", "80"}, want: "Multiple modes"},
		{name: "NDP with ARP", args: []string{"127.0.0.1", "--ndp", "--arp"}, want: "Multiple modes"},
		{name: "NDP with IPv4", args: []string{"2001:db8::1", "--ndp", "--ipv4"}, want: "NDP mode supports IPv6 only"},
		{name: "NDP with traceroute", args: []string{"2001:db8::1", "--ndp", "--route"}, want: "explicit probe mode"},
		{name: "explicit ICMP mode with traceroute", args: []string{"127.0.0.1", "--icmp", "--route"}, want: "explicit probe mode"},
		{name: "TCP mode with traceroute", args: []string{"127.0.0.1", "--tcp", "--route", "--port", "80"}, want: "explicit probe mode"},
		{name: "count with traceroute", args: []string{"127.0.0.1", "--route", "--count", "5"}, want: "--count is not supported with --route"},
		{name: "port with traceroute", args: []string{"127.0.0.1", "--route", "--port", "80"}, want: "--port is not supported with --route"},
		{name: "response-count stop with traceroute", args: []string{"127.0.0.1", "--route", "--stop-after", "3"}, want: "only the duration form"},
		{name: "max hops without traceroute", args: []string{"127.0.0.1", "--max-hops", "5"}, want: "only supported with --route"},
		{name: "port with ICMP", args: []string{"127.0.0.1", "--port", "80"}, want: "--port is only supported with --tcp or --udp"},
		{name: "size with TCP", args: []string{"127.0.0.1", "--tcp", "--port", "80", "--size", "64"}, want: "--size is only supported"},
		{name: "size with UDP service payload", args: []string{"127.0.0.1", "--udp", "--port", "53", "--size", "64"}, want: "ineffective with a custom or built-in UDP payload"},
		{name: "TTL with ARP", args: []string{"192.0.2.1", "--arp", "--ttl", "5"}, want: "--ttl is only supported"},
		{name: "MTU with NDP", args: []string{"2001:db8::1", "--ndp", "--mtu"}, want: "--mtu is only supported"},
		{name: "conflicting address families", args: []string{"127.0.0.1", "-4", "-6"}, want: "Cannot specify both -4 and -6"},
		{name: "IPv6 with ARP", args: []string{"127.0.0.1", "--arp", "--ipv6"}, want: "ARP mode supports IPv4 only"},
		{name: "Cisco with timestamp", args: []string{"127.0.0.1", "--cisco", "--timestamp"}, want: "incompatible with Timestamp"},
		{name: "invalid stop-after", args: []string{"127.0.0.1", "--stop-after", "never"}, want: "Invalid value for stop-after"},
		{name: "unknown flag", args: []string{"127.0.0.1", "--unknown"}, want: "flag provided but not defined"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := runCLI(t, test.args...)
			if result.exitCode == 0 {
				t.Fatalf("invalid arguments succeeded; output:\n%s", result.output)
			}
			if !strings.Contains(result.output, test.want) {
				t.Fatalf("output missing %q:\n%s", test.want, result.output)
			}
		})
	}
}

type cliResult struct {
	output   string
	exitCode int
}

func runCLI(t *testing.T, args ...string) cliResult {
	t.Helper()
	encodedArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("encode CLI arguments: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCLIHelperProcess$")
	cmd.Env = append(os.Environ(), "RTT_TEST_ARGS="+string(encodedArgs))
	output, err := cmd.CombinedOutput()
	if err == nil {
		return cliResult{output: string(output)}
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run CLI helper: %v", err)
	}
	return cliResult{output: string(output), exitCode: exitErr.ExitCode()}
}
