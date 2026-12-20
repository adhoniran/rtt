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

//! Ping engine scheduling loop, concurrent probe dispatch, stats aggregation, and headless sweeps.

use crate::config::AppConfig;
use crate::engine::audio::trigger_beep;
use crate::engine::external_exec::{
    PreparedExternalCommand, prepare_external_command, spawn_prepared_command,
};
use crate::engine::icmp::{IcmpEngine, IcmpOutcome, IcmpRequestConfig};
use crate::engine::neighbor::resolve_mac_batch;
use crate::engine::network::{
    LocalInterfaceInfo, ResolvedTarget, list_local_interfaces, resolve_interface_index,
    resolve_scope_id, resolve_target,
};
use crate::engine::tcp::{TcpRequestConfig, tcp_ping};
use crate::engine::udp::{CompiledUdpConfig, UdpRequestConfig, udp_ping};
use crate::export::{append_continuous_log, run_auto_export};
use crate::model::{
    BeepMode, HostState, IpFamilyPreference, PingProbeResult, ProtocolKind, TargetSpec,
};
use crate::parser::parse_targets;
use chrono::Local;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore, mpsc, watch};

/// Commands sent from the UI thread into the Tokio ping orchestrator.
#[derive(Debug)]
pub enum EngineCommand {
    /// Begins or resumes continuous periodic ping sweeps.
    Start,
    /// Pauses scheduled ping sweeps while preserving accumulated metrics.
    Stop,
    /// Zeroes counters, timestamps, and lower-pane buffers across all hosts.
    ResetStats,
    /// Replaces the active configuration and merges updated target lists cleanly.
    ApplyConfig(Box<AppConfig>),
    /// Enables or disables probing for a host identified by its 1-based `order`.
    SetHostDisabled {
        /// One-based insertion order matching [`TargetSpec::order`].
        order: usize,
        /// Target disabled flag (`true` pauses probes).
        disabled: bool,
    },
    /// Triggers an immediate one-shot sweep if no cycle is already in flight.
    PingOnceNow,
}

/// Snapshot published for immediate UI rendering without blocking Tokio workers.
#[derive(Debug, Clone)]
pub struct EngineSnapshot {
    /// Current per-host runtime state list shared across UI snapshot clones (`Arc::clone`).
    pub hosts: Arc<Vec<HostState>>,
    /// Whether continuous sweeps are active.
    pub running: bool,
    /// Total number of completed probe sweeps.
    pub completed_cycles: u64,
    /// Timestamp when the most recent sweep completed.
    pub last_cycle_time: Option<chrono::DateTime<Local>>,
    /// Local IPv4 interface addresses enumerated for Source IPv4 selection.
    pub local_ipv4_addrs: Vec<String>,
    /// Local IPv6 interface addresses enumerated for Source IPv6 selection.
    pub local_ipv6_addrs: Vec<String>,
    /// Full local interface descriptors (`name`, `index`, `ipv4`, `ipv6`).
    pub local_interfaces: Vec<LocalInterfaceInfo>,
}

/// Channel pair connecting the UI thread to the background ping engine task.
pub struct EngineHandle {
    /// Sender used by the UI thread to issue control commands.
    pub cmd_tx: mpsc::UnboundedSender<EngineCommand>,
    /// Watch receiver delivering latest [`EngineSnapshot`] updates.
    pub snapshot_rx: watch::Receiver<EngineSnapshot>,
    /// Receiver delivering operational engine warnings (log/export/command errors) to the UI.
    pub notice_rx: mpsc::UnboundedReceiver<String>,
}

/// Spawns the background Tokio ping engine and returns its control/snapshot [`EngineHandle`].
#[must_use]
pub fn spawn_engine(initial_cfg: AppConfig, start_running: bool) -> EngineHandle {
    spawn_engine_with_stop_after(initial_cfg, start_running, None)
}

/// Spawns the background Tokio ping engine with an optional CLI `--stop-after <duration>` deadline.
#[must_use]
pub fn spawn_engine_with_stop_after(
    initial_cfg: AppConfig,
    start_running: bool,
    stop_after_duration: Option<Duration>,
) -> EngineHandle {
    let specs = parse_targets(&initial_cfg.ping);
    let initial_hosts: Vec<HostState> = specs.into_iter().map(HostState::new).collect();
    let local_interfaces = list_local_interfaces();
    let local_ips = extract_ipv4_list(&local_interfaces);
    let local_ipv6s = extract_ipv6_list(&local_interfaces);

    let init_snap = EngineSnapshot {
        hosts: Arc::new(initial_hosts.clone()),
        running: start_running,
        completed_cycles: 0,
        last_cycle_time: None,
        local_ipv4_addrs: local_ips,
        local_ipv6_addrs: local_ipv6s,
        local_interfaces: local_interfaces.clone(),
    };

    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (snapshot_tx, snapshot_rx) = watch::channel(init_snap);
    let (notice_tx, notice_rx) = mpsc::unbounded_channel();

    tokio::spawn(run_engine_loop(
        initial_cfg,
        initial_hosts,
        start_running,
        stop_after_duration,
        local_interfaces,
        cmd_rx,
        snapshot_tx,
        notice_tx,
    ));

    EngineHandle {
        cmd_tx,
        snapshot_rx,
        notice_rx,
    }
}

struct SharedState {
    cfg: AppConfig,
    hosts: Vec<HostState>,
    running: bool,
    completed_cycles: u64,
    last_cycle_time: Option<chrono::DateTime<Local>>,
    local_interfaces: Vec<LocalInterfaceInfo>,
    resolved_cache: HashMap<(String, IpFamilyPreference), ResolvedTarget>,
    compiled_udp: CompiledUdpConfig,
}

fn compile_udp_and_notify(
    cfg: &AppConfig,
    notice_tx: Option<&mpsc::UnboundedSender<String>>,
) -> CompiledUdpConfig {
    let (compiled, warnings) = CompiledUdpConfig::from_app_config(cfg);
    if let Some(tx) = notice_tx {
        for warn in warnings {
            let _ = tx.send(warn);
        }
    }
    compiled
}

struct EngineLoopContext {
    shared: Arc<Mutex<SharedState>>,
    icmp: Arc<IcmpEngine>,
    snapshot_tx: watch::Sender<EngineSnapshot>,
    notice_tx: mpsc::UnboundedSender<String>,
    cycle_done_tx: mpsc::UnboundedSender<()>,
    cycle_in_flight: bool,
    cycles_in_current_run: u64,
    stop_after_duration: Option<Duration>,
    stop_deadline: Option<tokio::time::Instant>,
    next_ping_at: tokio::time::Instant,
    next_export_at: tokio::time::Instant,
}

impl EngineLoopContext {
    fn maybe_start_cycle(&mut self) {
        if !self.cycle_in_flight {
            self.cycle_in_flight = true;
            trigger_cycle_spawn(
                &self.shared,
                &self.icmp,
                &self.cycle_done_tx,
                &self.notice_tx,
            );
        }
    }

    async fn handle_command(
        &mut self,
        cmd: EngineCommand,
        interval_secs: u64,
        auto_export_secs: u64,
    ) {
        match cmd {
            EngineCommand::Start => {
                self.cycles_in_current_run = 0;
                {
                    let mut state = self.shared.lock().await;
                    state.running = true;
                    publish(&state, &self.snapshot_tx);
                }
                self.maybe_start_cycle();
                let now = tokio::time::Instant::now();
                self.stop_deadline = self.stop_after_duration.map(|d| now + d);
                self.next_ping_at = now + Duration::from_secs(interval_secs);
                self.next_export_at = now + Duration::from_secs(auto_export_secs);
            }
            EngineCommand::Stop => {
                self.stop_deadline = None;
                let mut state = self.shared.lock().await;
                state.running = false;
                publish(&state, &self.snapshot_tx);
            }
            EngineCommand::ResetStats => {
                let mut state = self.shared.lock().await;
                for host in &mut state.hosts {
                    host.reset_stats();
                }
                state.completed_cycles = 0;
                state.last_cycle_time = None;
                publish(&state, &self.snapshot_tx);
            }
            EngineCommand::SetHostDisabled { order, disabled } => {
                let mut state = self.shared.lock().await;
                if let Some(host) = state.hosts.iter_mut().find(|host| host.spec.order == order) {
                    host.disabled = disabled;
                }
                publish(&state, &self.snapshot_tx);
            }
            EngineCommand::PingOnceNow => {
                self.maybe_start_cycle();
            }
            EngineCommand::ApplyConfig(new_cfg) => {
                self.apply_config(*new_cfg).await;
            }
        }
    }

    async fn apply_config(&mut self, new_cfg: AppConfig) {
        let should_ping_now;
        {
            let mut state = self.shared.lock().await;
            let targets_changed = state.cfg.ping.hosts_text != new_cfg.ping.hosts_text
                || state.cfg.ping.ip_host_desc_format != new_cfg.ping.ip_host_desc_format
                || state.cfg.ping.skip_first_cidr != new_cfg.ping.skip_first_cidr
                || state.cfg.ping.skip_last_cidr != new_cfg.ping.skip_last_cidr
                || state.cfg.ping.ip_family != new_cfg.ping.ip_family;

            if targets_changed {
                let new_specs = parse_targets(&new_cfg.ping);
                state.hosts = merge_hosts_preserving_stats(&state.hosts, new_specs);
                state.resolved_cache.clear();
            }
            state.compiled_udp = compile_udp_and_notify(&new_cfg, Some(&self.notice_tx));
            state.cfg = new_cfg;
            state.local_interfaces = list_local_interfaces();
            should_ping_now = state.running && !self.cycle_in_flight;
            publish(&state, &self.snapshot_tx);
        }
        if should_ping_now {
            self.maybe_start_cycle();
        }
    }

    async fn handle_cycle_completed(&mut self) {
        self.cycle_in_flight = false;
        self.cycles_in_current_run += 1;
        let mut state = self.shared.lock().await;
        state.completed_cycles += 1;
        state.last_cycle_time = Some(Local::now());
        let max_cycles = state.cfg.ping.number_of_pings;
        if !state.cfg.ping.ping_every
            || (max_cycles > 0 && self.cycles_in_current_run >= max_cycles)
        {
            state.running = false;
        }
        publish(&state, &self.snapshot_tx);
        let next_secs = state.cfg.ping.ping_every_seconds.max(1);
        self.next_ping_at = tokio::time::Instant::now() + Duration::from_secs(next_secs);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_engine_loop(
    initial_cfg: AppConfig,
    initial_hosts: Vec<HostState>,
    start_running: bool,
    stop_after_duration: Option<Duration>,
    local_interfaces: Vec<LocalInterfaceInfo>,
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
    snapshot_tx: watch::Sender<EngineSnapshot>,
    notice_tx: mpsc::UnboundedSender<String>,
) {
    let (cycle_done_tx, mut cycle_done_rx) = mpsc::unbounded_channel::<()>();
    let now = tokio::time::Instant::now();
    let compiled_udp = compile_udp_and_notify(&initial_cfg, Some(&notice_tx));
    let mut ctx = EngineLoopContext {
        shared: Arc::new(Mutex::new(SharedState {
            cfg: initial_cfg,
            hosts: initial_hosts,
            running: start_running,
            completed_cycles: 0,
            last_cycle_time: None,
            local_interfaces,
            resolved_cache: HashMap::new(),
            compiled_udp,
        })),
        icmp: Arc::new(IcmpEngine::new()),
        snapshot_tx,
        notice_tx,
        cycle_done_tx,
        cycle_in_flight: false,
        cycles_in_current_run: 0,
        stop_after_duration,
        stop_deadline: if start_running {
            stop_after_duration.map(|d| now + d)
        } else {
            None
        },
        next_ping_at: now,
        next_export_at: now,
    };

    if start_running {
        ctx.maybe_start_cycle();
    }

    loop {
        let (is_running, ping_every, interval_secs, auto_export, auto_export_secs) = {
            let state = ctx.shared.lock().await;
            (
                state.running,
                state.cfg.ping.ping_every,
                state.cfg.ping.ping_every_seconds.max(1),
                state.cfg.advanced.auto_export,
                state.cfg.advanced.auto_export_seconds.max(5),
            )
        };

        let ping_sleep = if is_running && ping_every && !ctx.cycle_in_flight {
            tokio::time::sleep_until(ctx.next_ping_at)
        } else {
            tokio::time::sleep(Duration::from_secs(3600))
        };

        let export_sleep = if is_running && auto_export {
            tokio::time::sleep_until(ctx.next_export_at)
        } else {
            tokio::time::sleep(Duration::from_secs(3600))
        };

        let has_stop_deadline = is_running && ctx.stop_deadline.is_some();
        let stop_sleep = if let Some(deadline) = ctx.stop_deadline.filter(|_| is_running) {
            tokio::time::sleep_until(deadline)
        } else {
            tokio::time::sleep(Duration::from_secs(3600))
        };

        tokio::select! {
            Some(cmd) = cmd_rx.recv() => {
                ctx.handle_command(cmd, interval_secs, auto_export_secs).await;
            }
            Some(()) = cycle_done_rx.recv() => {
                ctx.handle_cycle_completed().await;
            }
            _ = ping_sleep, if is_running && ping_every && !ctx.cycle_in_flight => {
                ctx.maybe_start_cycle();
            }
            _ = stop_sleep, if has_stop_deadline => {
                ctx.stop_deadline = None;
                let mut state = ctx.shared.lock().await;
                state.running = false;
                publish(&state, &ctx.snapshot_tx);
            }
            _ = export_sleep, if is_running && auto_export => {
                let state = ctx.shared.lock().await;
                let hosts_clone = state.hosts.clone();
                let cfg_clone = state.cfg.clone();
                drop(state);
                if let Err(err) = run_auto_export(&hosts_clone, &cfg_clone).await {
                    tracing::warn!(
                        path = %cfg_clone.advanced.auto_export_path,
                        error = %err,
                        "Periodic auto-export failed"
                    );
                    let _ = ctx.notice_tx.send(format!("Auto-export failed: {err}"));
                }
                ctx.next_export_at = tokio::time::Instant::now() + Duration::from_secs(auto_export_secs);
            }
        }
    }
}

fn extract_ipv4_list(ifaces: &[LocalInterfaceInfo]) -> Vec<String> {
    let mut out = Vec::new();
    for iface in ifaces {
        for ip in &iface.ipv4 {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn extract_ipv6_list(ifaces: &[LocalInterfaceInfo]) -> Vec<String> {
    let mut out = Vec::new();
    for iface in ifaces {
        for ip in &iface.ipv6 {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

fn publish(state: &SharedState, tx: &watch::Sender<EngineSnapshot>) {
    let _ = tx.send(EngineSnapshot {
        hosts: Arc::new(state.hosts.clone()),
        running: state.running,
        completed_cycles: state.completed_cycles,
        last_cycle_time: state.last_cycle_time,
        local_ipv4_addrs: extract_ipv4_list(&state.local_interfaces),
        local_ipv6_addrs: extract_ipv6_list(&state.local_interfaces),
        local_interfaces: state.local_interfaces.clone(),
    });
}

fn protocol_merge_key(proto: ProtocolKind) -> (u8, u16) {
    match proto {
        ProtocolKind::Icmp => (0, 0),
        ProtocolKind::Tcp(port) => (1, port),
        ProtocolKind::Udp(port) => (2, port),
    }
}

fn merge_hosts_preserving_stats(
    existing: &[HostState],
    new_specs: Vec<TargetSpec>,
) -> Vec<HostState> {
    let mut prev_map: HashMap<(String, (u8, u16)), HostState> = existing
        .iter()
        .map(|host| {
            (
                (
                    host.spec.raw_input.clone(),
                    protocol_merge_key(host.spec.protocol),
                ),
                host.clone(),
            )
        })
        .collect();

    new_specs
        .into_iter()
        .map(|spec| {
            let key = (spec.raw_input.clone(), protocol_merge_key(spec.protocol));
            if let Some(mut old) = prev_map.remove(&key) {
                old.spec = spec;
                old
            } else {
                HostState::new(spec)
            }
        })
        .collect()
}

fn trigger_cycle_spawn(
    shared: &Arc<Mutex<SharedState>>,
    icmp: &Arc<IcmpEngine>,
    done_tx: &mpsc::UnboundedSender<()>,
    notice_tx: &mpsc::UnboundedSender<String>,
) {
    let shared_c = Arc::clone(shared);
    let icmp_c = Arc::clone(icmp);
    let done_c = done_tx.clone();
    let notice_c = notice_tx.clone();
    tokio::spawn(async move {
        execute_single_cycle(&shared_c, &icmp_c, Some(&notice_c)).await;
        let _ = done_c.send(());
    });
}

/// Runs one full concurrent ping sweep across all enabled hosts (used by both GUI engine and CLI headless mode).
#[must_use = "the returned `HostState` list holds the collected sweep results"]
pub async fn run_one_shot_sweep(cfg: &AppConfig) -> Vec<HostState> {
    let specs = parse_targets(&cfg.ping);
    let hosts: Vec<HostState> = specs.into_iter().map(HostState::new).collect();
    let icmp = Arc::new(IcmpEngine::new());
    let compiled_udp = compile_udp_and_notify(cfg, None);
    let shared = Arc::new(Mutex::new(SharedState {
        cfg: cfg.clone(),
        hosts,
        running: false,
        completed_cycles: 0,
        last_cycle_time: None,
        local_interfaces: Vec::new(),
        resolved_cache: HashMap::new(),
        compiled_udp,
    }));
    execute_single_cycle(&shared, &icmp, None).await;
    let state = shared.lock().await;
    state.hosts.clone()
}

/// Runs one or more concurrent sweeps for headless CLI exports respecting `--stop-after`.
#[must_use = "the returned `HostState` list holds the collected sweep results"]
pub async fn run_timed_sweep(
    cfg: &AppConfig,
    stop_duration: Option<Duration>,
    stop_cycles: Option<u64>,
) -> Vec<HostState> {
    if stop_duration.is_none() && stop_cycles.unwrap_or(1) <= 1 {
        return run_one_shot_sweep(cfg).await;
    }

    let specs = parse_targets(&cfg.ping);
    let hosts: Vec<HostState> = specs.into_iter().map(HostState::new).collect();
    let icmp = Arc::new(IcmpEngine::new());
    let compiled_udp = compile_udp_and_notify(cfg, None);
    let shared = Arc::new(Mutex::new(SharedState {
        cfg: cfg.clone(),
        hosts,
        running: true,
        completed_cycles: 0,
        last_cycle_time: None,
        local_interfaces: Vec::new(),
        resolved_cache: HashMap::new(),
        compiled_udp,
    }));
    let interval = Duration::from_secs(cfg.ping.ping_every_seconds.max(1));
    let max_cycles = stop_cycles.unwrap_or(u64::MAX);

    let sweep_loop = async {
        let mut completed = 0u64;
        loop {
            execute_single_cycle(&shared, &icmp, None).await;
            completed += 1;
            if completed >= max_cycles {
                break;
            }
            tokio::time::sleep(interval).await;
        }
    };

    if let Some(limit) = stop_duration {
        let _ = tokio::time::timeout(limit, sweep_loop).await;
    } else {
        sweep_loop.await;
    }

    let state = shared.lock().await;
    state.hosts.clone()
}

struct ProbeTaskOutput {
    order: usize,
    host_key: (String, IpFamilyPreference),
    resolved: ResolvedTarget,
    probe: PingProbeResult,
}

struct CycleSideEffects {
    beep_fail: bool,
    beep_recovery: bool,
    commands_to_run: Vec<PreparedExternalCommand>,
    command_errors: Vec<String>,
    log_rows: Vec<(HostState, PingProbeResult)>,
}

async fn execute_single_cycle(
    shared: &Arc<Mutex<SharedState>>,
    icmp: &Arc<IcmpEngine>,
    notice_tx: Option<&mpsc::UnboundedSender<String>>,
) {
    let (cfg, compiled_udp, targets, cache_snapshot) = {
        let state = shared.lock().await;
        let list: Vec<(usize, TargetSpec)> = state
            .hosts
            .iter()
            .filter(|host| !host.disabled)
            .map(|host| (host.spec.order, host.spec.clone()))
            .collect();
        (
            state.cfg.clone(),
            state.compiled_udp.clone(),
            list,
            state.resolved_cache.clone(),
        )
    };

    if targets.is_empty() {
        return;
    }

    let results = spawn_probe_tasks(&cfg, &compiled_udp, targets, &cache_snapshot, icmp).await;

    // Resolve MAC addresses for local subnet targets after ICMP/TCP exchange populated ARP/NDP tables.
    let ips_for_mac: Vec<IpAddr> = results.iter().filter_map(|item| item.resolved.ip).collect();
    let mac_map = resolve_mac_batch(ips_for_mac).await;

    let effects = apply_cycle_results(shared, results, &mac_map).await;
    dispatch_cycle_effects(&cfg, effects, notice_tx).await;
}

fn build_base_request_config(cfg: &AppConfig) -> IcmpRequestConfig {
    let interface_index = cfg
        .ping
        .source_interface
        .as_deref()
        .and_then(resolve_interface_index);
    let source_ipv4 = cfg
        .ping
        .source_ipv4
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok());
    let source_ipv6 = cfg
        .ping
        .source_ipv6
        .as_deref()
        .and_then(|s| crate::parser::split_ipv6_zone(s).0.parse::<Ipv6Addr>().ok());
    IcmpRequestConfig {
        timeout: Duration::from_millis(cfg.ping.ping_timeout_ms.max(50)),
        buffer_size: cfg.ping.buffer_size,
        ttl: cfg.ping.ttl,
        dont_fragment: cfg.ping.dont_fragment,
        source_ipv4,
        source_ipv6,
        interface_index,
        source_interface: cfg.ping.source_interface.clone(),
        target_scope_id: None,
    }
}

async fn execute_single_target_probe(
    spec: &TargetSpec,
    resolved: &ResolvedTarget,
    icmp: &IcmpEngine,
    base_c: &IcmpRequestConfig,
    compiled_udp: &CompiledUdpConfig,
    tcp_payload: Option<&str>,
) -> (IcmpOutcome, usize) {
    let target_scope_id = resolved
        .ip
        .and_then(|ip| resolve_scope_id(ip, spec.scope_zone.as_deref(), base_c.interface_index));

    match resolved.ip {
        Some(ip) => match spec.protocol {
            ProtocolKind::Icmp => {
                let req_for_target = IcmpRequestConfig {
                    target_scope_id,
                    ..base_c.clone()
                };
                (icmp.ping(ip, &req_for_target).await, base_c.buffer_size)
            }
            ProtocolKind::Tcp(port) => {
                let tcp_cfg = TcpRequestConfig {
                    timeout: base_c.timeout,
                    ttl: base_c.ttl,
                    dont_fragment: base_c.dont_fragment,
                    source_ipv4: base_c.source_ipv4,
                    source_ipv6: base_c.source_ipv6,
                    interface_index: base_c.interface_index,
                    target_scope_id,
                    tcp_payload: tcp_payload.filter(|s| !s.is_empty()).map(ToOwned::to_owned),
                };
                (
                    tcp_ping(ip, port, &tcp_cfg).await,
                    tcp_payload.map_or(0, str::len),
                )
            }
            ProtocolKind::Udp(port) => match compiled_udp.resolve_target_plan(spec, port) {
                Ok(plan) => {
                    let payload = plan.materialize_bytes();
                    let payload_len = payload.len();
                    let udp_cfg = UdpRequestConfig {
                        timeout: base_c.timeout,
                        ttl: base_c.ttl,
                        dont_fragment: base_c.dont_fragment,
                        source_ipv4: base_c.source_ipv4,
                        source_ipv6: base_c.source_ipv6,
                        interface_index: base_c.interface_index,
                        target_scope_id,
                    };
                    (udp_ping(ip, port, &payload, &udp_cfg).await, payload_len)
                }
                Err(err) => (IcmpOutcome::failure(err), 0),
            },
        },
        None => (
            IcmpOutcome::failure(
                resolved
                    .error
                    .clone()
                    .unwrap_or_else(|| "DNS resolution failed".to_string()),
            ),
            base_c.buffer_size,
        ),
    }
}

async fn spawn_probe_tasks(
    cfg: &AppConfig,
    compiled_udp: &CompiledUdpConfig,
    targets: Vec<(usize, TargetSpec)>,
    cache_snapshot: &HashMap<(String, IpFamilyPreference), ResolvedTarget>,
    icmp: &Arc<IcmpEngine>,
) -> Vec<ProbeTaskOutput> {
    let sem = Arc::new(Semaphore::new(
        cfg.advanced.max_concurrent_pings.clamp(1, 5000),
    ));
    let base_req = Arc::new(build_base_request_config(cfg));
    let udp_plan_cfg = Arc::new(compiled_udp.clone());
    let tcp_payload_shared: Option<Arc<str>> =
        (!cfg.ping.tcp_payload.is_empty()).then(|| Arc::from(cfg.ping.tcp_payload.as_str()));
    let ip_family = cfg.ping.ip_family;

    let mut handles = Vec::with_capacity(targets.len());
    for (order, spec) in targets {
        let sem_c = Arc::clone(&sem);
        let icmp_c = Arc::clone(icmp);
        let base_c = Arc::clone(&base_req);
        let udp_c = Arc::clone(&udp_plan_cfg);
        let tcp_payload_c = tcp_payload_shared.clone();
        let resolve_every = cfg.ping.resolve_every_ping;
        let cache_key = (spec.host.clone(), ip_family);
        let cached = cache_snapshot.get(&cache_key).cloned();

        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire_owned().await;
            let resolved = match (resolve_every, cached) {
                (false, Some(hit)) => hit,
                _ => resolve_target(&spec, ip_family).await,
            };

            let (outcome, data_size) = execute_single_target_probe(
                &spec,
                &resolved,
                &icmp_c,
                &base_c,
                &udp_c,
                tcp_payload_c.as_deref(),
            )
            .await;

            let probe = PingProbeResult {
                timestamp: Local::now(),
                target_ip: resolved.ip,
                resolved_hostname: resolved.hostname.clone(),
                reply_ip: outcome.reply_ip,
                succeeded: outcome.succeeded,
                status_text: outcome.status_text,
                rtt_us: outcome.rtt_us,
                ttl: outcome.ttl,
                data_size,
                protocol: spec.protocol,
            };
            ProbeTaskOutput {
                order,
                host_key: cache_key,
                resolved,
                probe,
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }
    results
}

async fn apply_cycle_results(
    shared: &Arc<Mutex<SharedState>>,
    results: Vec<ProbeTaskOutput>,
    mac_map: &HashMap<IpAddr, String>,
) -> CycleSideEffects {
    let mut effects = CycleSideEffects {
        beep_fail: false,
        beep_recovery: false,
        commands_to_run: Vec::new(),
        command_errors: Vec::new(),
        log_rows: Vec::new(),
    };

    let mut state = shared.lock().await;
    let state = &mut *state;
    let lower_mode = state.cfg.advanced.lower_pane_mode;
    let max_acc = state.cfg.advanced.max_accumulated_pings;
    let threshold = state.cfg.advanced.consecutive_fail_threshold;
    let high_res = state.cfg.view.high_resolution_ping_time;
    let adv = state.cfg.advanced.clone();

    // Index `order -> host slot` once per cycle to keep result consolidation `O(N)`.
    let order_to_idx: HashMap<usize, usize> = state
        .hosts
        .iter()
        .enumerate()
        .map(|(idx, host)| (host.spec.order, idx))
        .collect();

    for item in results {
        let target_ip = item.resolved.ip;
        state.resolved_cache.insert(item.host_key, item.resolved);

        let Some(&host_idx) = order_to_idx.get(&item.order) else {
            continue;
        };
        let host_state = &mut state.hosts[host_idx];
        if let Some(ip) = target_ip
            && let Some(mac) = mac_map.get(&ip)
        {
            host_state.mac_address = Some(mac.clone());
        }
        let probe_for_log = item.probe.clone();
        let (trig_fail, trig_rec) =
            host_state.record_probe(item.probe, lower_mode, max_acc, threshold);

        if trig_fail {
            effects.beep_fail |= adv.beep_on_fail;
            if adv.exec_on_fail && !adv.exec_on_fail_cmd.trim().is_empty() {
                match prepare_external_command(&adv.exec_on_fail_cmd, host_state, high_res) {
                    Ok(cmd) => effects.commands_to_run.push(cmd),
                    Err(err) => effects.command_errors.push(err),
                }
            }
        }
        if trig_rec {
            effects.beep_recovery |= adv.beep_on_success_after_fail;
            if adv.exec_on_success_after_fail && !adv.exec_on_success_cmd.trim().is_empty() {
                match prepare_external_command(&adv.exec_on_success_cmd, host_state, high_res) {
                    Ok(cmd) => effects.commands_to_run.push(cmd),
                    Err(err) => effects.command_errors.push(err),
                }
            }
        }
        if adv.log_to_file && (!adv.log_failed_only || !probe_for_log.succeeded) {
            effects.log_rows.push((host_state.clone(), probe_for_log));
        }
    }

    effects
}

async fn dispatch_cycle_effects(
    cfg: &AppConfig,
    effects: CycleSideEffects,
    notice_tx: Option<&mpsc::UnboundedSender<String>>,
) {
    if effects.beep_fail {
        trigger_beep(cfg.advanced.beep_type);
    } else if effects.beep_recovery {
        trigger_beep(BeepMode::RecoveryChime);
    }

    for err in effects.command_errors {
        tracing::warn!(reason = %err, "External alert command rejected by security policy");
        if let Some(tx) = notice_tx {
            let _ = tx.send(err);
        }
    }

    for cmd in effects.commands_to_run {
        spawn_prepared_command(cmd, notice_tx.cloned());
    }

    if !effects.log_rows.is_empty()
        && let Err(err) = append_continuous_log(cfg, &effects.log_rows).await
    {
        tracing::warn!(
            path = %cfg.advanced.log_file_path,
            error = %err,
            "Failed to write continuous log file"
        );
        if let Some(tx) = notice_tx {
            let _ = tx.send(format!("Continuous log failed: {err}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn engine_state_machine_handles_commands_and_preserves_stats() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let mut cfg = AppConfig::default();
        cfg.ping.ping_every = false;
        cfg.ping.ping_timeout_ms = 500;
        cfg.ping.hosts_text = format!("127.0.0.1:{port} LocalTcp");

        let mut handle = spawn_engine(cfg.clone(), false);
        let _ = handle.cmd_tx.send(EngineCommand::PingOnceNow);

        // Wait until at least one sweep completes.
        tokio::time::timeout(Duration::from_secs(3), async {
            while handle.snapshot_rx.borrow().completed_cycles == 0 {
                handle.snapshot_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("single ping cycle completed");

        {
            let snap = handle.snapshot_rx.borrow();
            assert_eq!(snap.hosts.len(), 1);
            assert_eq!(snap.hosts[0].total_sent_pings, 1);
        }

        // Adding a second host via ApplyConfig must keep existing stats on the first host.
        cfg.ping.hosts_text = format!("127.0.0.1:{port} LocalTcp\n127.0.0.1:{port} Copy");
        let _ = handle
            .cmd_tx
            .send(EngineCommand::ApplyConfig(Box::new(cfg)));
        tokio::time::timeout(Duration::from_secs(2), async {
            while handle.snapshot_rx.borrow().hosts.len() != 2 {
                handle.snapshot_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("config merged two hosts");
        assert_eq!(handle.snapshot_rx.borrow().hosts[0].total_sent_pings, 1);

        let _ = handle.cmd_tx.send(EngineCommand::SetHostDisabled {
            order: 1,
            disabled: true,
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !handle.snapshot_rx.borrow().hosts[0].disabled {
                handle.snapshot_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("host disabled state applied");

        let _ = handle.cmd_tx.send(EngineCommand::ResetStats);
        tokio::time::timeout(Duration::from_secs(2), async {
            while handle.snapshot_rx.borrow().completed_cycles != 0 {
                handle.snapshot_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("reset cleared completed cycles");
        assert_eq!(handle.snapshot_rx.borrow().hosts[0].total_sent_pings, 0);

        accept_task.abort();
    }

    #[tokio::test]
    async fn engine_reports_continuous_log_failures_via_notice_channel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let dir = std::env::temp_dir().join(format!("rtt_notice_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut cfg = AppConfig::default();
        cfg.ping.ping_every = false;
        cfg.ping.ping_timeout_ms = 500;
        cfg.ping.hosts_text = format!("127.0.0.1:{port} LocalTcp");
        cfg.advanced.log_to_file = true;
        // Opening a directory path as a log file fails cleanly across Linux, Windows, and macOS.
        cfg.advanced.log_file_path = dir.to_string_lossy().into_owned();

        let mut handle = spawn_engine(cfg, false);
        let _ = handle.cmd_tx.send(EngineCommand::PingOnceNow);

        let notice = tokio::time::timeout(Duration::from_secs(3), handle.notice_rx.recv())
            .await
            .expect("notice received before timeout")
            .expect("notice channel open");
        assert!(
            notice.contains("Continuous log failed"),
            "unexpected notice: {notice}"
        );

        accept_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
