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

//! Cross-platform asynchronous multi-host ICMP, TCP, and UDP ping monitor library.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod app;
pub mod engine;
pub mod model;
/// Native GPU desktop GUI built with `eframe` and `egui`.
pub mod ui;

pub use app::{cli, config, export, i18n, telemetry};
pub use model::parser;
