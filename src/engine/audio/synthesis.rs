// SPDX-FileCopyrightText: 2027 Adhoniran Gomes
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

//! In-memory PCM and RIFF/WAVE tone synthesis for cross-platform audio alerts.

use crate::model::BeepMode;

/// Synthesizes 16-bit mono `22050Hz` PCM samples with a decaying envelope for RAM audio playback.
pub(super) fn synthesize_beep_pcm(mode: BeepMode) -> Vec<i16> {
    let sample_rate = 22_050u32;
    let segments: &[(f32, u32)] = match mode {
        BeepMode::SystemDefault => &[(800.0, 160)],
        BeepMode::ShortAlert => &[(1046.0, 110)],
        BeepMode::DoubleBeep => &[(880.0, 100), (0.0, 50), (660.0, 130)],
        BeepMode::RecoveryChime => &[(523.25, 85), (659.25, 85), (783.99, 135)],
    };

    let mut samples: Vec<i16> = Vec::new();
    for &(freq, ms) in segments {
        let count = (sample_rate * ms / 1000) as usize;
        for i in 0..count {
            if freq <= 0.0 {
                samples.push(0);
            } else {
                let t = i as f32 / sample_rate as f32;
                let env = (1.0 - (i as f32 / count as f32)).clamp(0.05, 1.0);
                let val = (2.0 * std::f32::consts::PI * freq * t).sin() * 0.35 * env;
                samples.push((val * i16::MAX as f32) as i16);
            }
        }
    }
    samples
}

/// Wraps synthesized PCM samples in a RIFF/WAVE container for pipe playback (`pw-play`/`paplay`/`aplay`).
#[cfg(any(target_os = "linux", test))]
pub(super) fn synthesize_beep_wav(mode: BeepMode) -> Vec<u8> {
    let sample_rate = 22_050u32;
    let samples = synthesize_beep_pcm(mode);
    let data_bytes = (samples.len() * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // Mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for s in samples {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}
