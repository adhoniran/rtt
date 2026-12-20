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

//! Non-blocking cross-platform alert audio chimes with burst coalescing.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(target_os = "windows"))]
mod synthesis;
#[cfg(target_os = "windows")]
mod windows;

use crate::model::BeepMode;
#[cfg(not(target_os = "windows"))]
use std::io::Write;
use std::sync::{Arc, OnceLock};
use tokio::sync::Mutex;

fn beep_gate() -> &'static Arc<Mutex<()>> {
    static GATE: OnceLock<Arc<Mutex<()>>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(Mutex::new(())))
}

/// Triggers a non-blocking cross-platform alert beep/chime.
///
/// Overlapping alerts within a rapid burst are skipped via a non-blocking mutex guard
/// so rapid probe cycles never spawn concurrent audio players or collide on audio devices.
pub fn trigger_beep(mode: BeepMode) {
    let Ok(guard) = Arc::clone(beep_gate()).try_lock_owned() else {
        tracing::debug!(
            ?mode,
            "Sound alert skipped because another beep is already playing"
        );
        return;
    };

    tokio::spawn(async move {
        let _guard = guard;
        play_beep(mode).await;
    });
}

async fn play_beep(mode: BeepMode) {
    #[cfg(target_os = "windows")]
    windows::play_beep(mode).await;
    #[cfg(target_os = "linux")]
    linux::play_beep(mode).await;
    #[cfg(target_os = "macos")]
    macos::play_beep(mode).await;
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = mode;
        fallback_bel();
    }
}

#[cfg(not(target_os = "windows"))]
fn fallback_bel() {
    tracing::debug!("No audio player available; emitting terminal BEL");
    print!("\x07");
    if let Err(err) = std::io::stdout().flush() {
        tracing::debug!(error = %err, "Failed to flush stdout after terminal BEL");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn beep_gate_rejects_overlapping_bursts_while_locked() {
        // Hold exclusive gate cleanly via `lock_owned` so unrelated async tests never interfere
        // if they run concurrently, then release immediately after verifying `try_lock_owned`.
        let guard = Arc::clone(beep_gate()).lock_owned().await;
        assert!(
            Arc::clone(beep_gate()).try_lock_owned().is_err(),
            "overlapping beep burst must be rejected while locked"
        );
        drop(guard);
        assert!(Arc::clone(beep_gate()).try_lock_owned().is_ok());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn synthesize_beep_pcm_and_wav_are_nonempty() {
        use super::synthesis::{synthesize_beep_pcm, synthesize_beep_wav};
        for mode in [
            BeepMode::SystemDefault,
            BeepMode::ShortAlert,
            BeepMode::DoubleBeep,
            BeepMode::RecoveryChime,
        ] {
            let pcm = synthesize_beep_pcm(mode);
            assert!(pcm.len() > 2000);
            let wav = synthesize_beep_wav(mode);
            assert_eq!(wav.len(), 44 + pcm.len() * 2);
            assert_eq!(&wav[0..4], b"RIFF");
            assert_eq!(&wav[8..12], b"WAVE");
        }
    }
}
