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
	"fmt"
	"runtime"
)

const (
	goarch    = runtime.GOARCH
	goos      = runtime.GOOS
	copyright = "Copyright © 2026 Adhoniran Gomes"
	license   = `License: GPL-3.0-only (GNU General Public License version 3 only) <https://www.gnu.org/licenses/gpl-3.0.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.`
)

var (
	version = "dev"
	build   = "unknown"
)

func printVersion() {
	fmt.Println(formatVersion())
	fmt.Println()
}

func printUsage() {
	fmt.Println(formatUsage())
	fmt.Println()
}

func formatHeader() string {
	return fmt.Sprintf("RTT %s+build.g%s (%s/%s)\n%s", version, build, goos, goarch, copyright)
}

func formatVersion() string {
	return fmt.Sprintf("%s\n%s", formatHeader(), license)
}

func formatUsage() string {
	return fmt.Sprintf("%s\n\nUsage: rtt [options] <IP/Hostname>\nRun 'rtt -h' for details.", formatHeader())
}
