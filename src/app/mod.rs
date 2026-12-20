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

//! Application shell services: CLI parsing, INI persistence, report exports, i18n, and telemetry.

/// Command-line flag parser compatible with `PingInfoView` switches.
pub mod cli;
/// INI configuration loader, writer, and path discovery (`rtt.cfg`).
pub mod config;
/// Multi-format exporters, continuous logger, and background auto-export.
pub mod export;
/// Localization table supporting `rtt_lng.ini` and built-in English defaults.
pub mod i18n;
/// Lightweight structured `tracing` subscriber for runtime diagnostics and error telemetry.
pub mod telemetry;
