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

pub(super) async fn play_beep(mode: BeepMode) {
    if let Err(err) = tokio::task::spawn_blocking(move || {
        use windows_sys::Win32::System::Diagnostics::Debug::Beep;
        // SAFETY: `Beep(freq, duration)` is a stateless Win32 FFI call with plain integer parameters.
        unsafe {
            match mode {
                BeepMode::SystemDefault => {
                    Beep(800, 180);
                }
                BeepMode::ShortAlert => {
                    Beep(1046, 120);
                }
                BeepMode::DoubleBeep => {
                    Beep(880, 110);
                    std::thread::sleep(Duration::from_millis(60));
                    Beep(660, 140);
                }
                BeepMode::RecoveryChime => {
                    Beep(523, 90);
                    Beep(659, 90);
                    Beep(784, 140);
                }
            }
        }
    })
    .await
    {
        tracing::warn!(error = %err, "Win32 beep task failed");
    }
}
