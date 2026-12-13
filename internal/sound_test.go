// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"strings"
	"testing"
	"time"
)

func TestDecodeEmbeddedSounds(t *testing.T) {
	for name, data := range map[string][]byte{
		"success": successOGG,
		"failure": failureOGG,
	} {
		t.Run(name, func(t *testing.T) {
			pcm, sampleRate, channels, err := decodeOGGBytes(data)
			if err != nil {
				t.Fatalf("decode embedded sound: %v", err)
			}
			if len(pcm) == 0 || sampleRate <= 0 || channels <= 0 {
				t.Fatalf("decoded audio = %d bytes, %d Hz, %d channels; want non-empty audio format", len(pcm), sampleRate, channels)
			}
		})
	}
}

func TestDecodeOGGBytesRejectsInvalidInput(t *testing.T) {
	if _, _, _, err := decodeOGGBytes([]byte("not an OGG file")); err == nil {
		t.Fatal("decodeOGGBytes() accepted invalid audio data")
	}
}

func TestPlayIsSafeWhenAudioIsUnavailable(t *testing.T) {
	var nilManager *SoundManager
	nilManager.Play(Success)

	(&SoundManager{}).Play(Failure)
}

func TestAudioIsNotInitializedUntilRequested(t *testing.T) {
	if SM.context != nil || SM.cache != nil {
		t.Fatal("audio was initialized before a sound notification was requested")
	}
	SM.Play(Success)
	if SM.context != nil || SM.cache != nil {
		t.Fatal("playing without an initialized context unexpectedly initialized audio")
	}
}

func TestWaitForAudioReadyReturnsWhenInitialized(t *testing.T) {
	ready := make(chan struct{})
	close(ready)

	if err := waitForAudioReady(ready, time.Second); err != nil {
		t.Fatalf("waitForAudioReady() = %v, want nil", err)
	}
}

func TestWaitForAudioReadyTimesOut(t *testing.T) {
	err := waitForAudioReady(make(chan struct{}), 10*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("waitForAudioReady() = %v, want timeout error", err)
	}
}
