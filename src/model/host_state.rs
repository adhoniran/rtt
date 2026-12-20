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

//! Per-host runtime metrics, lower-pane history buffers, and formatting helpers.

use crate::model::{ColumnId, LowerPaneMode, ProtocolKind, TargetSpec};
use chrono::{DateTime, Local};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

const MAX_PLOT_SAMPLES: usize = 300;

/// Single RTT data point retained for real-time plotting in the lower pane.
#[derive(Debug, Clone, Copy)]
pub struct PlotSample {
    /// Sample timestamp in seconds since the Unix epoch.
    pub epoch_secs: f64,
    /// Measured round-trip latency in milliseconds (`0.0` for failures).
    pub rtt_ms: f64,
    /// Whether the probe succeeded (`true`) or failed (`false`).
    pub succeeded: bool,
}

/// Outcome of a single probe execution.
#[derive(Debug, Clone)]
pub struct PingProbeResult {
    /// Local timestamp captured when the probe finished.
    pub timestamp: DateTime<Local>,
    /// Target IP address used for this probe, if resolved.
    pub target_ip: Option<IpAddr>,
    /// Hostname resolved dynamically (when applicable).
    pub resolved_hostname: Option<String>,
    /// IP address reported as the reply sender.
    pub reply_ip: Option<IpAddr>,
    /// Whether the probe succeeded.
    pub succeeded: bool,
    /// Short probe outcome text (`Succeeded`, `Timed out`, error message).
    pub status_text: String,
    /// Round-trip latency in microseconds when the probe succeeded.
    pub rtt_us: Option<u64>,
    /// Time-to-live / Hop Limit reported in the reply packet, if available.
    pub ttl: Option<u8>,
    /// Payload size in bytes used for the probe.
    pub data_size: usize,
    /// Probe transport protocol (ICMP or TCP).
    pub protocol: ProtocolKind,
}

/// Individual ping history entry for Lower Pane (`All` / `FailedOnly` modes).
#[derive(Debug, Clone)]
pub struct LowerPaneEntry {
    /// Probe completion timestamp.
    pub timestamp: DateTime<Local>,
    /// Whether the probe succeeded.
    pub succeeded: bool,
    /// Probe outcome status string.
    pub status_text: String,
    /// Round-trip latency in microseconds.
    pub rtt_us: Option<u64>,
    /// Response TTL / Hop Limit if available.
    pub ttl: Option<u8>,
    /// Responding IP address.
    pub reply_ip: Option<IpAddr>,
    /// Echo payload size in bytes.
    pub data_size: usize,
    /// Protocol used for this probe.
    pub protocol: ProtocolKind,
}

impl LowerPaneEntry {
    fn from_probe(probe: PingProbeResult) -> Self {
        Self {
            timestamp: probe.timestamp,
            succeeded: probe.succeeded,
            status_text: probe.status_text,
            rtt_us: probe.rtt_us,
            ttl: probe.ttl,
            reply_ip: probe.reply_ip,
            data_size: probe.data_size,
            protocol: probe.protocol,
        }
    }
}

/// Grouped status-change entry for Lower Pane (`StatusChangesOnly` mode).
#[derive(Debug, Clone)]
pub struct LowerPaneGroupedEntry {
    /// Timestamp of the first probe in this contiguous status streak.
    pub start_time: DateTime<Local>,
    /// Timestamp of the latest probe in this contiguous status streak.
    pub end_time: DateTime<Local>,
    /// Outcome status shared by all probes in this streak.
    pub succeeded: bool,
    /// Latest human-readable status label in the streak.
    pub status_text: String,
    /// Number of consecutive probes aggregated in this span.
    pub pings_count: u64,
    /// Most recent RTT sample in microseconds.
    pub last_rtt_us: Option<u64>,
    /// Mean RTT across succeeded samples in microseconds.
    pub avg_rtt_us: Option<f64>,
    /// Accumulated RTT sum in microseconds for computing averages.
    pub rtt_sum_us: u128,
    /// Count of probes with valid RTT samples in this span.
    pub rtt_samples: u64,
    /// Latest replying IP address in the streak.
    pub reply_ip: Option<IpAddr>,
}

/// Runtime state and metrics for a single monitored host row.
#[derive(Debug, Clone)]
pub struct HostState {
    /// Static target configuration parsed from the host list.
    pub spec: TargetSpec,
    /// Display hostname shown in the Host Name column.
    pub host_name_display: String,
    /// Latest resolved IP address for this target.
    pub ip_address: Option<IpAddr>,
    /// Latest replying IP address returned by probes.
    pub reply_ip: Option<IpAddr>,
    /// Resolved layer-2 MAC address for local subnet peers.
    pub mac_address: Option<String>,
    /// Cumulative number of succeeded probes.
    pub succeed_count: u64,
    /// Cumulative number of failed probes.
    pub failed_count: u64,
    /// Displayed consecutive failed count (retains last streak after recovery until a new failure begins, per `PingInfoView` v1.65).
    pub consecutive_failed_display: u32,
    /// Current active consecutive failure streak (resets to 0 on success).
    pub current_fail_streak: u32,
    /// Whether the last failure streak reached the configured alert threshold.
    pub alert_triggered_for_streak: bool,
    /// Highest consecutive failure streak recorded since launch or reset.
    pub max_consecutive_failed: u32,
    /// Timestamp when `max_consecutive_failed` was achieved.
    pub max_consecutive_failed_time: Option<DateTime<Local>>,
    /// Total probes dispatched to this host.
    pub total_sent_pings: u64,
    /// Outcome of the most recent probe (`None` before first probe).
    pub last_ping_succeeded: Option<bool>,
    /// Latest human-readable status message.
    pub last_ping_status: String,
    /// Latest probe round-trip latency in microseconds.
    pub last_ping_time_us: Option<u64>,
    /// Latest observed reply TTL / Hop Limit.
    pub last_ping_ttl: Option<u8>,
    /// Cumulative RTT sum in microseconds across succeeded probes.
    pub rtt_sum_us: u128,
    /// Number of valid RTT samples recorded for Welford statistics.
    pub rtt_samples_count: u64,
    /// Incremental Welford running mean RTT in microseconds.
    pub rtt_mean_us: f64,
    /// Incremental Welford sum of squared deviations in microseconds squared.
    pub rtt_m2_us: f64,
    /// Previous valid RTT sample in microseconds used to compute consecutive jitter.
    pub last_jitter_sample_us: Option<u64>,
    /// Cumulative sum of absolute consecutive RTT deltas in microseconds.
    pub jitter_sum_us: u128,
    /// Number of consecutive valid RTT delta pairs accumulated in `jitter_sum_us`.
    pub jitter_pairs: u64,
    /// Minimum observed RTT in microseconds.
    pub min_ping_time_us: Option<u64>,
    /// Maximum observed RTT in microseconds.
    pub max_ping_time_us: Option<u64>,
    /// Timestamp of the last successful probe.
    pub last_succeed_on: Option<DateTime<Local>>,
    /// Timestamp of the last failed probe.
    pub last_failed_on: Option<DateTime<Local>>,
    /// Whether probing is paused/disabled for this target.
    pub disabled: bool,
    /// Shared reference-counted lower-pane history and latency plot buffers (`O(1)` snapshot clone).
    pub history: Arc<RwLock<HostHistory>>,
}

/// Bounded lower-pane history and live plot buffers stored separately via `Arc<RwLock<_>>`.
#[derive(Debug)]
pub struct HostHistory {
    /// Bounded recent probe entries displayed in the lower inspection pane.
    pub lower_entries: VecDeque<LowerPaneEntry>,
    /// Bounded status-streak spans displayed when `StatusChangesOnly` is active.
    pub grouped_entries: VecDeque<LowerPaneGroupedEntry>,
    /// Bounded recent RTT points for live latency plotting.
    pub plot_samples: VecDeque<PlotSample>,
}

impl Default for HostHistory {
    fn default() -> Self {
        Self {
            lower_entries: VecDeque::new(),
            grouped_entries: VecDeque::new(),
            plot_samples: VecDeque::with_capacity(256),
        }
    }
}

fn push_bounded<T>(buf: &mut VecDeque<T>, item: T, capacity: usize) {
    let cap = capacity.max(1);
    while buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(item);
}

impl HostState {
    /// Initializes fresh monitoring metrics for a parsed [`TargetSpec`].
    #[must_use]
    pub fn new(spec: TargetSpec) -> Self {
        let host_name_display = spec.host.clone();
        let ip_address = spec.initial_ip;
        Self {
            spec,
            host_name_display,
            ip_address,
            reply_ip: None,
            mac_address: None,
            succeed_count: 0,
            failed_count: 0,
            consecutive_failed_display: 0,
            current_fail_streak: 0,
            alert_triggered_for_streak: false,
            max_consecutive_failed: 0,
            max_consecutive_failed_time: None,
            total_sent_pings: 0,
            last_ping_succeeded: None,
            last_ping_status: String::new(),
            last_ping_time_us: None,
            last_ping_ttl: None,
            rtt_sum_us: 0,
            rtt_samples_count: 0,
            rtt_mean_us: 0.0,
            rtt_m2_us: 0.0,
            last_jitter_sample_us: None,
            jitter_sum_us: 0,
            jitter_pairs: 0,
            min_ping_time_us: None,
            max_ping_time_us: None,
            last_succeed_on: None,
            last_failed_on: None,
            disabled: false,
            history: Arc::new(RwLock::new(HostHistory::default())),
        }
    }

    /// Executes a read-only closure against this host's shared [`HostHistory`].
    pub fn read_history<R>(&self, reader: impl FnOnce(&HostHistory) -> R) -> R {
        let guard = self.history.read().unwrap_or_else(|e| e.into_inner());
        reader(&guard)
    }

    /// Clears all counters, timestamps, and lower-pane buffers while preserving configuration.
    pub fn reset_stats(&mut self) {
        self.reply_ip = None;
        self.succeed_count = 0;
        self.failed_count = 0;
        self.consecutive_failed_display = 0;
        self.current_fail_streak = 0;
        self.alert_triggered_for_streak = false;
        self.max_consecutive_failed = 0;
        self.max_consecutive_failed_time = None;
        self.total_sent_pings = 0;
        self.last_ping_succeeded = None;
        self.last_ping_status.clear();
        self.last_ping_time_us = None;
        self.last_ping_ttl = None;
        self.rtt_sum_us = 0;
        self.rtt_samples_count = 0;
        self.rtt_mean_us = 0.0;
        self.rtt_m2_us = 0.0;
        self.last_jitter_sample_us = None;
        self.jitter_sum_us = 0;
        self.jitter_pairs = 0;
        self.min_ping_time_us = None;
        self.max_ping_time_us = None;
        self.last_succeed_on = None;
        self.last_failed_on = None;
        let mut history = self.history.write().unwrap_or_else(|e| e.into_inner());
        history.lower_entries.clear();
        history.grouped_entries.clear();
        history.plot_samples.clear();
    }

    /// Percentage of total sent probes that ended in failure (`0.0..=100.0`).
    #[must_use]
    pub fn percent_failed(&self) -> f64 {
        if self.total_sent_pings == 0 {
            0.0
        } else {
            (self.failed_count as f64 / self.total_sent_pings as f64) * 100.0
        }
    }

    /// Arithmetic mean RTT in microseconds across succeeded probes.
    #[must_use]
    pub fn average_ping_time_us(&self) -> Option<f64> {
        if self.succeed_count == 0 {
            None
        } else {
            Some(self.rtt_sum_us as f64 / self.succeed_count as f64)
        }
    }

    /// Population standard deviation of RTT samples in microseconds (Welford algorithm).
    #[must_use]
    pub fn stddev_ping_time_us(&self) -> Option<f64> {
        if self.rtt_samples_count == 0 {
            None
        } else {
            Some(
                (self.rtt_m2_us / self.rtt_samples_count as f64)
                    .max(0.0)
                    .sqrt(),
            )
        }
    }

    /// Mean absolute RTT delta between consecutive succeeded probes in microseconds.
    #[must_use]
    pub fn jitter_us(&self) -> Option<f64> {
        if self.jitter_pairs == 0 {
            None
        } else {
            Some(self.jitter_sum_us as f64 / self.jitter_pairs as f64)
        }
    }

    /// Formats the current cell text for `col` in either millisecond or high-resolution display mode.
    #[must_use]
    pub fn format_column(&self, col: ColumnId, high_res: bool) -> String {
        match col {
            ColumnId::HostName => self.host_name_display.clone(),
            ColumnId::IpAddress => self.ip_address.map_or_default(|ip| ip.to_string()),
            ColumnId::ReplyIpAddress => self.reply_ip.map_or_default(|ip| ip.to_string()),
            ColumnId::MacAddress => self.mac_address.clone().unwrap_or_default(),
            ColumnId::SucceedCount => self.succeed_count.to_string(),
            ColumnId::FailedCount => self.failed_count.to_string(),
            ColumnId::ConsecutiveFailedCount => self.consecutive_failed_display.to_string(),
            ColumnId::MaxConsecutiveFailedCount => self.max_consecutive_failed.to_string(),
            ColumnId::MaxConsecutiveFailedTime => format_opt_dt(self.max_consecutive_failed_time),
            ColumnId::PercentFailed => format!("{:.2}%", self.percent_failed()),
            ColumnId::TotalSentPings => self.total_sent_pings.to_string(),
            ColumnId::LastPingStatus => self.last_ping_status.clone(),
            ColumnId::LastPingTime => self
                .last_ping_time_us
                .map_or_default(|us| format_rtt_us(us as f64, high_res)),
            ColumnId::LastPingTtl => self.last_ping_ttl.map_or_default(|ttl| ttl.to_string()),
            ColumnId::AveragePingTime => self
                .average_ping_time_us()
                .map_or_default(|us| format_rtt_us(us, high_res)),
            ColumnId::MinimumPingTime => self
                .min_ping_time_us
                .map_or_default(|us| format_rtt_us(us as f64, high_res)),
            ColumnId::MaximumPingTime => self
                .max_ping_time_us
                .map_or_default(|us| format_rtt_us(us as f64, high_res)),
            ColumnId::JitterPingTime => self
                .jitter_us()
                .map_or_default(|us| format_rtt_us(us, high_res)),
            ColumnId::StdDevPingTime => self
                .stddev_ping_time_us()
                .map_or_default(|us| format_rtt_us(us, high_res)),
            ColumnId::LastSucceedOn => format_opt_dt(self.last_succeed_on),
            ColumnId::LastFailedOn => format_opt_dt(self.last_failed_on),
            ColumnId::Description => self.spec.description.clone(),
            ColumnId::Order => self.spec.order.to_string(),
            ColumnId::Disabled => {
                if self.disabled {
                    "Yes".to_string()
                } else {
                    "No".to_string()
                }
            }
        }
    }

    /// Applies one probe result, returning alert triggers `(failed_trigger, recovery_trigger)`.
    pub fn record_probe(
        &mut self,
        res: PingProbeResult,
        lower_mode: LowerPaneMode,
        max_accumulated: usize,
        consecutive_threshold: u32,
    ) -> (bool, bool) {
        let alerts = self.update_ping_counters(&res, consecutive_threshold);
        let mut history = self.history.write().unwrap_or_else(|e| e.into_inner());
        push_plot_sample(&mut history, &res);
        record_lower_pane_entry(&mut history, res, lower_mode, max_accumulated);
        alerts
    }

    fn update_ping_counters(
        &mut self,
        res: &PingProbeResult,
        consecutive_threshold: u32,
    ) -> (bool, bool) {
        self.total_sent_pings += 1;
        if let Some(ip) = res.target_ip {
            self.ip_address = Some(ip);
        }
        if let Some(name) = &res.resolved_hostname
            && !name.is_empty()
        {
            self.host_name_display = name.clone();
        }
        if let Some(reply_ip) = res.reply_ip {
            self.reply_ip = Some(reply_ip);
        }

        self.last_ping_succeeded = Some(res.succeeded);
        self.last_ping_status.clone_from(&res.status_text);
        self.last_ping_ttl = res.ttl;

        let threshold = consecutive_threshold.max(1);
        let mut trigger_fail = false;
        let mut trigger_recovery = false;

        if res.succeeded {
            self.succeed_count += 1;
            self.last_succeed_on = Some(res.timestamp);
            if self.current_fail_streak > 0 && self.alert_triggered_for_streak {
                trigger_recovery = true;
            }
            self.current_fail_streak = 0;
            self.alert_triggered_for_streak = false;

            if let Some(us) = res.rtt_us {
                self.last_ping_time_us = Some(us);
                self.rtt_sum_us += u128::from(us);
                let sample = us as f64;
                self.rtt_samples_count += 1;
                let delta = sample - self.rtt_mean_us;
                self.rtt_mean_us += delta / self.rtt_samples_count as f64;
                self.rtt_m2_us += delta * (sample - self.rtt_mean_us);
                if let Some(prev) = self.last_jitter_sample_us {
                    self.jitter_sum_us += u128::from(us.abs_diff(prev));
                    self.jitter_pairs += 1;
                }
                self.last_jitter_sample_us = Some(us);
                self.min_ping_time_us = Some(self.min_ping_time_us.map_or(us, |prev| prev.min(us)));
                self.max_ping_time_us = Some(self.max_ping_time_us.map_or(us, |prev| prev.max(us)));
            }
        } else {
            self.failed_count += 1;
            self.last_failed_on = Some(res.timestamp);
            self.last_ping_time_us = None;
            self.current_fail_streak = self.current_fail_streak.saturating_add(1);
            self.consecutive_failed_display = self.current_fail_streak;

            if self.current_fail_streak > self.max_consecutive_failed {
                self.max_consecutive_failed = self.current_fail_streak;
                self.max_consecutive_failed_time = Some(res.timestamp);
            }

            if self.current_fail_streak >= threshold {
                self.alert_triggered_for_streak = true;
                trigger_fail = true;
            }
        }

        (trigger_fail, trigger_recovery)
    }
}

fn push_plot_sample(history: &mut HostHistory, res: &PingProbeResult) {
    let sample = PlotSample {
        epoch_secs: res.timestamp.timestamp_millis() as f64 / 1000.0,
        rtt_ms: res.rtt_us.map_or(0.0, |us| us as f64 / 1000.0),
        succeeded: res.succeeded,
    };
    push_bounded(&mut history.plot_samples, sample, MAX_PLOT_SAMPLES);
}

fn record_lower_pane_entry(
    history: &mut HostHistory,
    res: PingProbeResult,
    lower_mode: LowerPaneMode,
    max_accumulated: usize,
) {
    let cap = max_accumulated.max(1);
    match lower_mode {
        LowerPaneMode::AllPings => {
            push_bounded(
                &mut history.lower_entries,
                LowerPaneEntry::from_probe(res),
                cap,
            );
        }
        LowerPaneMode::FailedOnly => {
            if !res.succeeded {
                push_bounded(
                    &mut history.lower_entries,
                    LowerPaneEntry::from_probe(res),
                    cap,
                );
            }
        }
        LowerPaneMode::StatusChangesOnly => merge_or_push_grouped_entry(history, res, cap),
        LowerPaneMode::Disabled => {}
    }
}

fn merge_or_push_grouped_entry(history: &mut HostHistory, res: PingProbeResult, cap: usize) {
    if let Some(last) = history.grouped_entries.back_mut()
        && last.succeeded == res.succeeded
    {
        last.end_time = res.timestamp;
        last.pings_count += 1;
        last.status_text = res.status_text;
        last.last_rtt_us = res.rtt_us;
        if let Some(us) = res.rtt_us {
            last.rtt_sum_us += u128::from(us);
            last.rtt_samples += 1;
            last.avg_rtt_us = Some(last.rtt_sum_us as f64 / last.rtt_samples as f64);
        }
        if res.reply_ip.is_some() {
            last.reply_ip = res.reply_ip;
        }
        return;
    }

    let (rtt_sum_us, rtt_samples, avg_rtt_us) = match res.rtt_us {
        Some(us) => (u128::from(us), 1, Some(us as f64)),
        None => (0, 0, None),
    };
    push_bounded(
        &mut history.grouped_entries,
        LowerPaneGroupedEntry {
            start_time: res.timestamp,
            end_time: res.timestamp,
            succeeded: res.succeeded,
            status_text: res.status_text,
            pings_count: 1,
            last_rtt_us: res.rtt_us,
            avg_rtt_us,
            rtt_sum_us,
            rtt_samples,
            reply_ip: res.reply_ip,
        },
        cap,
    );
}

/// Formats an optional timestamp as `YYYY-MM-DD HH:MM:SS`, or an empty string when `None`.
#[must_use]
pub fn format_opt_dt(dt: Option<DateTime<Local>>) -> String {
    dt.map_or_default(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
}

/// Formats a round-trip latency from microseconds into `ms` (high-resolution or rounded integer).
#[must_use]
pub fn format_rtt_us(us: f64, high_res: bool) -> String {
    let ms = us / 1000.0;
    if high_res {
        format!("{ms:.3} ms")
    } else {
        format!("{} ms", ms.round() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    #[test]
    fn lower_pane_entries_keep_newest_at_back_for_top_display() {
        let spec = TargetSpec {
            order: 1,
            raw_input: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            initial_ip: Some("127.0.0.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "Local".into(),
            group: None,
        };
        let mut host = HostState::new(spec);
        let t0 = Local::now();
        let t1 = t0 + TimeDelta::seconds(5);

        host.record_probe(
            PingProbeResult {
                timestamp: t0,
                target_ip: host.ip_address,
                resolved_hostname: None,
                reply_ip: host.ip_address,
                succeeded: true,
                status_text: "Older".into(),
                rtt_us: Some(1000),
                ttl: Some(64),
                data_size: 32,
                protocol: ProtocolKind::Icmp,
            },
            LowerPaneMode::AllPings,
            100,
            1,
        );
        host.record_probe(
            PingProbeResult {
                timestamp: t1,
                target_ip: host.ip_address,
                resolved_hostname: None,
                reply_ip: host.ip_address,
                succeeded: true,
                status_text: "Newest".into(),
                rtt_us: Some(2000),
                ttl: Some(64),
                data_size: 32,
                protocol: ProtocolKind::Icmp,
            },
            LowerPaneMode::AllPings,
            100,
            1,
        );

        host.read_history(|history| {
            let len = history.lower_entries.len();
            assert_eq!(len, 2);
            // Row 0 in reversed display order must be the newest ping:
            assert_eq!(history.lower_entries[len - 1].status_text, "Newest");
            assert_eq!(history.lower_entries[len - 2].status_text, "Older");
        });

        let cloned = host.clone();
        assert!(
            Arc::ptr_eq(&host.history, &cloned.history),
            "cloning HostState must share HostHistory in O(1)"
        );
    }

    fn make_probe(
        succeeded: bool,
        status: &str,
        rtt_us: Option<u64>,
        offset_s: i64,
    ) -> PingProbeResult {
        PingProbeResult {
            timestamp: Local::now() + TimeDelta::seconds(offset_s),
            target_ip: Some("127.0.0.1".parse().unwrap()),
            resolved_hostname: None,
            reply_ip: succeeded.then(|| "127.0.0.1".parse().unwrap()),
            succeeded,
            status_text: status.into(),
            rtt_us,
            ttl: succeeded.then_some(64),
            data_size: 32,
            protocol: ProtocolKind::Icmp,
        }
    }

    #[test]
    fn status_changes_only_merges_streaks_and_alert_hysteresis_works() {
        let spec = TargetSpec {
            order: 1,
            raw_input: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            initial_ip: Some("127.0.0.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "Local".into(),
            group: None,
        };
        let mut host = HostState::new(spec);

        // Two successes merge into 1 span under StatusChangesOnly with averaged RTT.
        assert_eq!(
            host.record_probe(
                make_probe(true, "OK", Some(1000), 0),
                LowerPaneMode::StatusChangesOnly,
                50,
                2
            ),
            (false, false)
        );
        assert_eq!(
            host.record_probe(
                make_probe(true, "OK", Some(3000), 1),
                LowerPaneMode::StatusChangesOnly,
                50,
                2
            ),
            (false, false)
        );
        // First failure does NOT alert when threshold = 2; second failure triggers alert.
        assert_eq!(
            host.record_probe(
                make_probe(false, "Timeout", None, 2),
                LowerPaneMode::StatusChangesOnly,
                50,
                2
            ),
            (false, false)
        );
        assert_eq!(
            host.record_probe(
                make_probe(false, "Timeout", None, 3),
                LowerPaneMode::StatusChangesOnly,
                50,
                2
            ),
            (true, false)
        );
        // Recovery triggers recovery chime once.
        assert_eq!(
            host.record_probe(
                make_probe(true, "OK", Some(2000), 4),
                LowerPaneMode::StatusChangesOnly,
                50,
                2
            ),
            (false, true)
        );

        host.read_history(|history| {
            assert_eq!(history.grouped_entries.len(), 3);
            assert_eq!(history.grouped_entries[0].pings_count, 2);
            assert_eq!(history.grouped_entries[0].avg_rtt_us, Some(2000.0));
            assert_eq!(history.grouped_entries[1].pings_count, 2);
            assert!(!history.grouped_entries[1].succeeded);
            assert_eq!(history.grouped_entries[2].pings_count, 1);
            assert!(history.grouped_entries[2].succeeded);
        });
    }

    #[test]
    fn computes_welford_stddev_and_jitter_across_failures_and_resets() {
        let spec = TargetSpec {
            order: 1,
            raw_input: "127.0.0.1".into(),
            host: "127.0.0.1".into(),
            initial_ip: Some("127.0.0.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "Local".into(),
            group: None,
        };
        let mut host = HostState::new(spec);
        assert!(host.stddev_ping_time_us().is_none());
        assert!(host.jitter_us().is_none());

        // Samples: 1000 us, fail, 3000 us, 5000 us
        // Valid samples: [1000, 3000, 5000] -> mean = 3000, variance = ((2000^2)+0+(2000^2))/3, stddev ~= 1632.993
        // Consecutive valid deltas: |3000-1000|=2000, |5000-3000|=2000 -> jitter = 2000.0
        for (i, rtt) in [(0, Some(1000)), (1, None), (2, Some(3000)), (3, Some(5000))] {
            host.record_probe(
                make_probe(rtt.is_some(), "P", rtt, i),
                LowerPaneMode::Disabled,
                10,
                1,
            );
        }

        let sd = host.stddev_ping_time_us().expect("stddev present");
        let expected_sd = ((2_000.0_f64.powi(2) * 2.0) / 3.0).sqrt();
        assert!((sd - expected_sd).abs() < 1e-6);
        assert_eq!(host.jitter_us(), Some(2000.0));
        assert_eq!(
            host.lookup_command_var("Jitter", true).as_deref(),
            Some("2.000 ms")
        );

        host.reset_stats();
        assert!(host.stddev_ping_time_us().is_none());
        assert!(host.jitter_us().is_none());
    }
}
