// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestVersionAndUsageFormats(t *testing.T) {
	originalVersion, originalBuild := version, build
	version, build = "dev", "d03f396"
	t.Cleanup(func() {
		version, build = originalVersion, originalBuild
	})

	header := fmt.Sprintf("RTT dev+build.gd03f396 (%s/%s)\nCopyright © 2026 Adhoniran Gomes", runtime.GOOS, runtime.GOARCH)

	if got, want := formatVersion(), header+"\n"+license; got != want {
		t.Errorf("formatVersion() = %q, want %q", got, want)
	}

	wantUsage := header + "\n\nUsage: rtt [options] <IP/Hostname>\nRun 'rtt -h' for details."
	if got := formatUsage(); got != wantUsage {
		t.Errorf("formatUsage() = %q, want %q", got, wantUsage)
	}
}

func TestVersionMetadataDefaultsAreInformative(t *testing.T) {
	if version != "dev" {
		t.Errorf("default version = %q, want %q", version, "dev")
	}
	if build != "unknown" {
		t.Errorf("default build = %q, want %q", build, "unknown")
	}
}

func TestVersionDeclaresGPL3Only(t *testing.T) {
	if !strings.Contains(license, "GPL-3.0-only") {
		t.Fatalf("version license = %q, want GPL-3.0-only", license)
	}
}
