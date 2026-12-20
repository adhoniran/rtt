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

//! macOS in-memory `AudioToolbox` (`AudioQueue`) audio chime playback.

use super::fallback_bel;
use super::synthesis::synthesize_beep_pcm;
use crate::model::BeepMode;

pub(super) async fn play_beep(mode: BeepMode) {
    let samples = synthesize_beep_pcm(mode);
    let played = tokio::task::spawn_blocking(move || play_pcm_audiotoolbox(&samples))
        .await
        .unwrap_or(false);
    if !played {
        fallback_bel();
    }
}

mod macos_audio {
    use std::ffi::c_void;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    #[repr(C)]
    struct AudioStreamBasicDescription {
        m_sample_rate: f64,
        m_format_id: u32,
        m_format_flags: u32,
        m_bytes_per_packet: u32,
        m_frames_per_packet: u32,
        m_bytes_per_frame: u32,
        m_channels_per_frame: u32,
        m_bits_per_channel: u32,
        m_reserved: u32,
    }

    #[repr(C)]
    pub(super) struct AudioQueueBuffer {
        m_audio_data_bytes_capacity: u32,
        m_audio_data: *mut c_void,
        m_audio_data_byte_size: u32,
        m_user_data: *mut c_void,
        m_packet_description_capacity: u32,
        m_packet_descriptions: *mut c_void,
        m_packet_description_count: u32,
    }

    type AudioQueueRef = *mut c_void;
    type OSStatus = i32;
    type AudioQueueOutputCallback =
        extern "C" fn(user_data: *mut c_void, aq: AudioQueueRef, buf: *mut AudioQueueBuffer);

    #[link(name = "AudioToolbox", kind = "framework")]
    unsafe extern "C" {
        fn AudioQueueNewOutput(
            in_format: *const AudioStreamBasicDescription,
            in_callback_proc: AudioQueueOutputCallback,
            in_user_data: *mut c_void,
            in_callback_run_loop: *mut c_void,
            in_callback_run_loop_mode: *const c_void,
            in_flags: u32,
            out_aq: *mut AudioQueueRef,
        ) -> OSStatus;

        fn AudioQueueAllocateBuffer(
            in_aq: AudioQueueRef,
            in_buffer_byte_size: u32,
            out_buffer: *mut *mut AudioQueueBuffer,
        ) -> OSStatus;

        fn AudioQueueEnqueueBuffer(
            in_aq: AudioQueueRef,
            in_buffer: *mut AudioQueueBuffer,
            in_num_packet_descs: u32,
            in_packet_descs: *const c_void,
        ) -> OSStatus;

        fn AudioQueueStart(in_aq: AudioQueueRef, in_start_time: *const c_void) -> OSStatus;
        fn AudioQueueStop(in_aq: AudioQueueRef, in_immediate: u8) -> OSStatus;
        fn AudioQueueDispose(in_aq: AudioQueueRef, in_immediate: u8) -> OSStatus;
    }

    extern "C" fn aq_output_callback(
        user_data: *mut c_void,
        _aq: AudioQueueRef,
        _buf: *mut AudioQueueBuffer,
    ) {
        if user_data.is_null() {
            return;
        }
        // SAFETY: `user_data` points to `signal` kept alive past `AudioQueueDispose(..., 1)`.
        unsafe {
            let pair = &*user_data.cast::<(Mutex<bool>, Condvar)>();
            if let Ok(mut done) = pair.0.lock() {
                *done = true;
                pair.1.notify_all();
            }
        }
    }

    pub(super) fn play_pcm(samples: &[i16]) -> bool {
        let Ok(byte_len) = u32::try_from(samples.len().saturating_mul(2)) else {
            return false;
        };
        if byte_len == 0 {
            return true;
        }
        let fmt = AudioStreamBasicDescription {
            m_sample_rate: 22_050.0,
            m_format_id: u32::from_be_bytes(*b"lpcm"),
            m_format_flags: 4 | 8, // kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked
            m_bytes_per_packet: 2,
            m_frames_per_packet: 1,
            m_bytes_per_frame: 2,
            m_channels_per_frame: 1,
            m_bits_per_channel: 16,
            m_reserved: 0,
        };

        let signal = Arc::new((Mutex::new(false), Condvar::new()));
        let signal_ptr = Arc::as_ptr(&signal).cast::<c_void>().cast_mut();
        let mut queue: AudioQueueRef = std::ptr::null_mut();

        // SAFETY: valid ASBD, static C callback, and stack-anchored `signal_ptr` joined before drop.
        unsafe {
            if AudioQueueNewOutput(
                &raw const fmt,
                aq_output_callback,
                signal_ptr,
                std::ptr::null_mut(),
                std::ptr::null(),
                0,
                &raw mut queue,
            ) != 0
                || queue.is_null()
            {
                return false;
            }

            let mut buf: *mut AudioQueueBuffer = std::ptr::null_mut();
            if AudioQueueAllocateBuffer(queue, byte_len, &raw mut buf) != 0 || buf.is_null() {
                AudioQueueDispose(queue, 1);
                return false;
            }

            let mut pcm_bytes = Vec::with_capacity(byte_len as usize);
            for s in samples {
                pcm_bytes.extend_from_slice(&s.to_le_bytes());
            }
            if (*buf).m_audio_data.is_null() || (*buf).m_audio_data_bytes_capacity < byte_len {
                AudioQueueDispose(queue, 1);
                return false;
            }
            std::ptr::copy_nonoverlapping(
                pcm_bytes.as_ptr(),
                (*buf).m_audio_data.cast::<u8>(),
                byte_len as usize,
            );
            (*buf).m_audio_data_byte_size = byte_len;

            if AudioQueueEnqueueBuffer(queue, buf, 0, std::ptr::null()) != 0
                || AudioQueueStart(queue, std::ptr::null()) != 0
            {
                AudioQueueStop(queue, 1);
                AudioQueueDispose(queue, 1);
                return false;
            }

            let wait_limit = Duration::from_millis((samples.len() as u64 * 1000 / 22_050) + 400);
            if let Ok(guard) = signal.0.lock() {
                let _ = signal
                    .1
                    .wait_timeout_while(guard, wait_limit, |done| !*done);
            }
            std::thread::sleep(Duration::from_millis(25));
            AudioQueueStop(queue, 1);
            AudioQueueDispose(queue, 1);
        }
        true
    }
}

fn play_pcm_audiotoolbox(samples: &[i16]) -> bool {
    macos_audio::play_pcm(samples)
}
