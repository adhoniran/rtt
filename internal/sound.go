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

package internal

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/oto/v3"
	"github.com/jfreymuth/oggvorbis"
)

//go:embed assets/success.ogg
var successOGG []byte

//go:embed assets/failure.ogg
var failureOGG []byte

// SoundType define o enum para os tipos de som
type SoundType int

const (
	Success SoundType = iota
	Failure
)

// SoundManager gerencia o contexto de áudio e o cache
type SoundManager struct {
	context       *oto.Context
	cache         map[SoundType][]byte
	initOnce      sync.Once
	initializeErr error
}

const soundInitializationTimeout = 5 * time.Second

var SM = &SoundManager{}

// PrepareSoundNotifications initializes audio support before probes start and logs failures without aborting them.
func PrepareSoundNotifications() {
	if err := SM.initialize(soundInitializationTimeout); err != nil {
		log.Printf("Warning: unable to initialize audio output; sound notifications are disabled: %v", err)
	}
}

func (sm *SoundManager) initialize(timeout time.Duration) error {
	if sm == nil {
		return errors.New("sound manager is unavailable")
	}
	sm.initOnce.Do(func() {
		sm.initializeErr = sm.initializeAudio(timeout)
	})
	return sm.initializeErr
}

func (sm *SoundManager) initializeAudio(timeout time.Duration) error {
	sm.cache = make(map[SoundType][]byte)

	sampleRate := 44100
	channels := 2

	successData, sr, ch, err := decodeOGGBytes(successOGG)
	var decodeErrors []error
	if err == nil {
		sm.cache[Success] = successData
		sampleRate = sr
		channels = ch
	} else {
		decodeErrors = append(decodeErrors, fmt.Errorf("decode success sound: %w", err))
	}

	failureData, fsr, fch, err := decodeOGGBytes(failureOGG)
	if err == nil {
		sm.cache[Failure] = failureData
		if len(sm.cache) == 1 { // Se success.ogg falhou, usa propriedades do failure.ogg
			sampleRate = fsr
			channels = fch
		}
	} else {
		decodeErrors = append(decodeErrors, fmt.Errorf("decode failure sound: %w", err))
	}

	if len(sm.cache) == 0 {
		return fmt.Errorf("no embedded audio files could be decoded: %w", errors.Join(decodeErrors...))
	}

	// Configuração do Contexto de Áudio com os dados reais dos OGGs
	op := &oto.NewContextOptions{
		SampleRate:   sampleRate,
		ChannelCount: channels,
		Format:       oto.FormatFloat32LE,
	}

	ctx, ready, err := oto.NewContext(op)
	if err != nil {
		return fmt.Errorf("create audio output context: %w", err)
	}
	if err := waitForAudioReady(ready, timeout); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("initialize audio output: %w", err)
	}

	sm.context = ctx
	return nil
}

func waitForAudioReady(ready <-chan struct{}, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ready:
		return nil
	case <-timer.C:
		return fmt.Errorf("audio output initialization timed out after %s", timeout)
	}
}

// decodeOGGBytes lê os dados embarcados e decodifica para Float32LE RAW PCM ([]byte) para performance máxima
func decodeOGGBytes(data []byte) ([]byte, int, int, error) {
	// Decodifica o OGG para um slice de float32
	dataFloat32, format, err := oggvorbis.ReadAll(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("failed to decode embedded audio file: %v", err)
	}

	// Converte []float32 para []byte sem cópia extra usando unsafe.Slice
	var dataBytes []byte
	if len(dataFloat32) > 0 {
		dataBytes = unsafe.Slice((*byte)(unsafe.Pointer(&dataFloat32[0])), len(dataFloat32)*4)
	}

	return dataBytes, format.SampleRate, format.Channels, nil
}

// Play toca o som via ENUM. Se houver erro na inicialização, ela apenas ignora (silencioso).
func (sm *SoundManager) Play(st SoundType) {
	if sm == nil || sm.context == nil {
		return
	}

	data, ok := sm.cache[st]
	if !ok {
		return
	}

	// Cria e toca o som de forma não-bloqueante
	player := sm.context.NewPlayer(bytes.NewReader(data))
	player.Play()
}
