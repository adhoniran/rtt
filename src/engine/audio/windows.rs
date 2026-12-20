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

//! Windows alert tones via Win32 `Beep`.

use crate::model::BeepMode;
use std::time::Duration;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
}

pub(super) async fn play_beep(mode: BeepMode) {
    if let Err(err) = tokio::task::spawn_blocking(move || {
        // SAFETY: `Beep(freq, duration)` is a stateless Win32 `kernel32.dll` FFI call with plain integer parameters.
        unsafe {
            match mode {
                BeepMode::SystemDefault => {
                    let _ = Beep(800, 180);
                }
                BeepMode::ShortAlert => {
                    let _ = Beep(1046, 120);
                }
                BeepMode::DoubleBeep => {
                    let _ = Beep(880, 110);
                    std::thread::sleep(Duration::from_millis(60));
                    let _ = Beep(660, 140);
                }
                BeepMode::RecoveryChime => {
                    let _ = Beep(523, 90);
                    let _ = Beep(659, 90);
                    let _ = Beep(784, 140);
                }
            }
        }
    })
    .await
    {
        tracing::warn!(error = %err, "Win32 beep task failed");
    }
}
