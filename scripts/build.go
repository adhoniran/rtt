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

// build.go — Cross-platform build script (Linux, macOS, Windows)
// Usage: go run scripts/build.go

//go:build ignore

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	binName   = "rtt"
	outputDir = "bin"
	sourceDir = "./cmd/rtt/"
)

func gitOutput(args ...string) string {
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func main() {
	version := gitOutput("describe", "--tags", "--abbrev=0")
	if version == "" {
		version = "dev"
	}

	build := gitOutput("rev-parse", "--short", "HEAD")
	if build == "" {
		build = "unknown"
	}

	// Ensure the output directory exists at the project root.
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to create output directory: %v\n", err)
		os.Exit(1)
	}

	// Select the executable suffix for the target operating system.
	targetOS := os.Getenv("GOOS")
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	outputName := binName
	if targetOS == "windows" && !strings.HasSuffix(strings.ToLower(outputName), ".exe") {
		outputName += ".exe"
	}
	outputPath := filepath.Join(outputDir, outputName)

	ldflags := fmt.Sprintf("-X main.version=%s -X main.build=%s", version, build)

	fmt.Printf("Building RTT %s (build: %s) -> %s...\n", version, build, outputPath)

	// Aponta para o pacote principal na raiz (assumindo que o main.go está na raiz ou ajuste o caminho do pacote)
	cmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", outputPath, sourceDir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Build failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Build successful.")
}
