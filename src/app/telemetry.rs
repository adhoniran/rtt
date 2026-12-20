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

//! Lightweight structured `tracing` subscriber for diagnostics and runtime error telemetry.

use chrono::Local;
use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Level, Metadata, Subscriber, span};

static INIT: Once = Once::new();

/// Initializes the global `tracing` subscriber once using `RTT_LOG` or `RUST_LOG`
/// (defaulting to `warn` for `rtt` and `error` for third-party crates).
pub fn init_tracing() {
    INIT.call_once(|| {
        let spec = std::env::var("RTT_LOG")
            .or_else(|_| std::env::var("RUST_LOG"))
            .unwrap_or_else(|_| String::from("warn"));
        let subscriber = RttSubscriber::from_spec(&spec);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// Parses a verbosity filter directive (`off`, `error`, `warn`, `info`, `debug`, `trace`).
#[must_use]
pub fn parse_level_filter(spec: &str) -> Option<LevelFilter> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::OFF),
        "error" => Some(LevelFilter::ERROR),
        "warn" | "warning" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

struct RttSubscriber {
    app_level: LevelFilter,
    deps_level: LevelFilter,
    next_id: AtomicU64,
}

impl RttSubscriber {
    fn from_spec(spec: &str) -> Self {
        let mut app_level = LevelFilter::WARN;
        let mut deps_level = LevelFilter::ERROR;

        for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if let Some((target, lvl_str)) = token.split_once('=') {
                if let Some(lvl) = parse_level_filter(lvl_str) {
                    if target.trim().eq_ignore_ascii_case("rtt") {
                        app_level = lvl;
                    } else if target.trim() == "*" || target.trim().eq_ignore_ascii_case("all") {
                        app_level = lvl;
                        deps_level = lvl;
                    }
                }
            } else if let Some(lvl) = parse_level_filter(token) {
                app_level = lvl;
            }
        }

        Self {
            app_level,
            deps_level,
            next_id: AtomicU64::new(1),
        }
    }

    fn effective_limit(&self, target: &str) -> LevelFilter {
        if target == "rtt" || target.starts_with("rtt::") {
            self.app_level
        } else {
            self.deps_level
        }
    }
}

impl Subscriber for RttSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.effective_limit(metadata.target())
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.app_level.max(self.deps_level))
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        span::Id::from_u64(raw)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = EventFormatter::default();
        event.record(&mut visitor);

        let meta = event.metadata();
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
        let lvl = format_level(*meta.level());
        let target = meta.target();
        let _ = writeln!(
            std::io::stderr().lock(),
            "[{ts} {lvl} {target}] {}{}",
            visitor.message,
            visitor.fields
        );
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

fn format_level(level: Level) -> &'static str {
    match level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN",
        Level::INFO => "INFO",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    }
}

#[derive(Default)]
struct EventFormatter {
    message: String,
    fields: String,
}

impl EventFormatter {
    fn push_kv(&mut self, field: &Field, val: fmt::Arguments<'_>) {
        if field.name() == "message" {
            let _ = write!(self.message, "{val}");
        } else {
            let _ = write!(self.fields, " {}={val}", field.name());
        }
    }
}

impl Visit for EventFormatter {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.push_kv(field, format_args!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_kv(field, format_args!("{value}"));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push_kv(field, format_args!("{value}"));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_kv(field, format_args!("{value}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subscriber_parses_levels_and_scopes_dependencies() {
        let sub = RttSubscriber::from_spec("debug");
        assert_eq!(sub.effective_limit("rtt::engine"), LevelFilter::DEBUG);
        assert_eq!(sub.effective_limit("zbus::connection"), LevelFilter::ERROR);

        let all = RttSubscriber::from_spec("all=info,rtt=trace");
        assert_eq!(all.effective_limit("rtt::ui"), LevelFilter::TRACE);
        assert_eq!(all.effective_limit("egui"), LevelFilter::INFO);
    }
}
