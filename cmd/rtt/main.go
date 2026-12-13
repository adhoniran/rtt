// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"rtt/internal"

	"github.com/fatih/color"
)

func main() {
	cfg := &internal.AppConfig{}
	var stopAfterStr string
	helpSections := registerFlags(flag.CommandLine, cfg, &stopAfterStr)
	flag.CommandLine.Usage = func() {
		printHelp(flag.CommandLine.Output(), helpSections)
	}

	// Parse customizado para permitir flags e IP misturados
	args := os.Args[1:]
	var positionals []string
	for len(args) > 0 {
		if err := flag.CommandLine.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			color.Red("Error parsing command line: %v", err)
			os.Exit(2)
		}
		args = flag.Args()
		if len(args) > 0 {
			positionals = append(positionals, args[0])
			args = args[1:]
		}
	}

	if cfg.Version {
		if flag.NFlag() > 1 || len(positionals) > 0 {
			color.Red("Error: Version flag (-v, --version) cannot be used with other options.")
			os.Exit(1)
		}
		printVersion()
		os.Exit(0)
	}

	if len(positionals) < 1 {
		printUsage()
		os.Exit(1)
	}
	cfg.Target = positionals[0]

	if cfg.Numeric {
		network := "ip"
		if cfg.IPv4 {
			network = "ip4"
		} else if cfg.IPv6 {
			network = "ip6"
		}
		if addr, err := net.ResolveIPAddr(network, cfg.Target); err == nil {
			cfg.Target = addr.String()
		}
	}

	if stopAfterStr != "" {
		if strings.HasSuffix(stopAfterStr, "s") {
			val, err := strconv.Atoi(strings.TrimSuffix(stopAfterStr, "s"))
			if err != nil {
				color.Red("Error: Invalid value for stop-after seconds: %v", stopAfterStr)
				os.Exit(1)
			}
			cfg.StopAfterSeconds = val
		} else {
			val, err := strconv.Atoi(stopAfterStr)
			if err != nil {
				color.Red("Error: Invalid value for stop-after: %v", stopAfterStr)
				os.Exit(1)
			}
			cfg.StopAfter = val
		}
	}

	if err := validateConfig(cfg, explicitlySetFlags(flag.CommandLine), strings.HasSuffix(stopAfterStr, "s")); err != nil {
		color.Red("Error: %v", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if cfg.StopAfterSeconds > 0 {
		var timeoutCancel context.CancelFunc
		ctx, timeoutCancel = context.WithTimeout(ctx, time.Duration(cfg.StopAfterSeconds)*time.Second)
		defer timeoutCancel()
	}

	reporter := newConsoleReporter(cfg, os.Stdout, os.Stderr)
	if cfg.Route {
		if err := internal.TraceRoute(ctx, cfg, true, reporter); err != nil {
			color.Red("Error: %v", err)
			os.Exit(1)
		}
		return
	}
	if cfg.Beep {
		internal.PrepareSoundNotifications()
	}

	var err error
	if cfg.ModeICMP {
		err = internal.RunICMP(ctx, cfg, reporter)
	} else if cfg.ModeTCP {
		err = internal.RunTCP(ctx, cfg, reporter)
	} else if cfg.ModeUDP {
		err = internal.RunUDP(ctx, cfg, reporter)
	} else if cfg.ModeARP {
		err = internal.RunARP(ctx, cfg, reporter)
	} else if cfg.ModeNDP {
		err = internal.RunNDP(ctx, cfg, reporter)
	}
	if err != nil {
		color.Red("Error: %v", err)
		os.Exit(1)
	}
}
