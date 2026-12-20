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

//! Linux audio playback streaming in-memory WAV bytes over `pw-play`, `paplay`, or `aplay` `stdin`.

use super::fallback_bel;
use super::synthesis::synthesize_beep_wav;
use crate::model::BeepMode;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub(super) async fn play_beep(mode: BeepMode) {
    let wav = synthesize_beep_wav(mode);
    // Stream synthesized WAV directly over anonymous pipe `stdin` without touching `/tmp`
    // and without requiring `libasound.so.2` in the ELF dynamic header.
    let players: &[(&str, &[&str])] = &[
        ("pw-play", &["-"]),
        ("paplay", &[]),
        ("aplay", &["-q", "-t", "wav"]),
    ];

    for (bin, args) in players {
        if try_play_via_stdin(bin, args, &wav).await {
            return;
        }
    }
    fallback_bel();
}

async fn try_play_via_stdin(bin: &str, args: &[&str], wav: &[u8]) -> bool {
    let Ok(mut child) = tokio::process::Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take()
        && let Err(err) = stdin.write_all(wav).await
    {
        tracing::debug!(player = bin, error = %err, "Failed to stream WAV audio over stdin");
        drop(stdin);
        let _ = child.wait().await;
        return false;
    }

    match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
        Ok(Ok(status)) => status.success(),
        Ok(Err(err)) => {
            tracing::debug!(player = bin, error = %err, "Error waiting for audio player process");
            false
        }
        Err(_) => {
            tracing::debug!(player = bin, "Audio playback timed out; terminating player");
            let _ = child.kill().await;
            let _ = child.wait().await;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stdin_player_consumes_wav_without_creating_temp_file() {
        let wav = synthesize_beep_wav(BeepMode::ShortAlert);
        assert!(try_play_via_stdin("cat", &[], &wav).await);
        assert!(!try_play_via_stdin("rtt_nonexistent_audio_bin_xyz", &[], &wav).await);
    }
}
