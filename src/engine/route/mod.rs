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

//! Cross-platform asynchronous on-demand Traceroute engine (`IP_RECVERR` on Linux, `SOCK_DGRAM` ICMP/fallback on macOS, `IpHelper` on Windows).

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use crate::engine::network::reverse_dns_lookup;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// Outcome recorded for one probe within a single Traceroute hop (`1..=3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteProbeSample {
    /// Responder IP address (`None` on timeout or local socket failure).
    pub address: Option<IpAddr>,
    /// Optional reverse-DNS hostname for [`Self::address`].
    pub hostname: Option<String>,
    /// Measured round-trip latency in microseconds when responded.
    pub rtt_us: Option<u64>,
    /// Whether the probe expired without an ICMP/UDP reply (`*`).
    pub timed_out: bool,
    /// Optional non-timeout diagnostic message.
    pub error: Option<String>,
    /// `true` when the target host itself replied (`PortUnreachable` or Echo Reply).
    pub reached: bool,
}

impl RouteProbeSample {
    pub(crate) fn timed_out() -> Self {
        Self {
            address: None,
            hostname: None,
            rtt_us: None,
            timed_out: true,
            error: None,
            reached: false,
        }
    }

    pub(crate) fn failure(err: impl Into<String>) -> Self {
        Self {
            address: None,
            hostname: None,
            rtt_us: None,
            timed_out: false,
            error: Some(err.into()),
            reached: false,
        }
    }
}

/// Aggregated row containing the three sequential probes for one TTL hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteHopRow {
    /// IPv4 TTL / IPv6 Hop Limit (`1..=64`).
    pub hop: u8,
    /// Three sequential probe samples collected at this hop distance.
    pub probes: [RouteProbeSample; 3],
}

/// Streaming lifecycle events delivered from a running Traceroute task.
#[derive(Debug, Clone)]
pub enum RouteEvent {
    /// Initial handshake confirming backend engine and resolved destination IP.
    Started {
        /// Original host/display label for the window header.
        target: String,
        /// Target IP address being traced.
        ip: IpAddr,
        /// Maximum hop cap for this run.
        max_hops: u8,
        /// OS traceroute implementation label shown in the UI.
        backend: &'static str,
    },
    /// Emitted once all three probes for `hop` complete.
    HopCompleted(Box<RouteHopRow>),
    /// Normal completion after reaching target or hitting `max_hops`.
    Finished {
        /// `true` if any hop probe reached `ip`.
        reached: bool,
    },
    /// Stopped early by user cancellation or dialog close.
    Cancelled,
    /// Fatal traceroute startup error.
    Failed(String),
}

/// Parameters controlling an on-demand Traceroute execution.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    /// Maximum TTL / Hop Limit to probe (`1..=64`, default `30`).
    pub max_hops: u8,
    /// Per-probe response timeout duration.
    pub timeout: Duration,
    /// Performs cached async reverse-DNS lookups on intermediate hop IPs.
    pub resolve_hostnames: bool,
    /// Optional local IPv4 source address.
    pub source_ipv4: Option<Ipv4Addr>,
    /// Optional local IPv6 source address.
    pub source_ipv6: Option<Ipv6Addr>,
    /// Optional OS interface index for socket binding.
    pub interface_index: Option<u32>,
    /// Optional IPv6 link-local scope ID.
    pub target_scope_id: Option<u32>,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            max_hops: 30,
            timeout: Duration::from_millis(1500),
            resolve_hostnames: true,
            source_ipv4: None,
            source_ipv6: None,
            interface_index: None,
            target_scope_id: None,
        }
    }
}

/// Handle controlling a running background Traceroute task.
pub struct RouteHandle {
    /// Live event stream consumed by the Traceroute UI dialog.
    pub rx: mpsc::UnboundedReceiver<RouteEvent>,
    cancel_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl RouteHandle {
    /// Requests clean cancellation of the background Traceroute task.
    pub fn cancel(&mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

impl Drop for RouteHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Spawns a dedicated background Tokio task tracing `target_ip` hop-by-hop.
#[must_use]
pub fn spawn_traceroute(target_label: String, target_ip: IpAddr, cfg: RouteConfig) -> RouteHandle {
    let (tx, rx) = mpsc::unbounded_channel();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let task = tokio::spawn(run_traceroute_task(
        target_label,
        target_ip,
        cfg,
        tx,
        cancel_rx,
    ));
    RouteHandle {
        rx,
        cancel_tx: Some(cancel_tx),
        task,
    }
}

async fn run_traceroute_task(
    target_label: String,
    target_ip: IpAddr,
    cfg: RouteConfig,
    tx: mpsc::UnboundedSender<RouteEvent>,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    let max_hops = cfg.max_hops.clamp(1, 64);
    let backend = platform_backend_name();
    let _ = tx.send(RouteEvent::Started {
        target: target_label,
        ip: target_ip,
        max_hops,
        backend,
    });

    #[cfg(target_os = "macos")]
    if let Some(used_cli) =
        unix::maybe_run_macos_subproc_if_restricted(target_ip, max_hops, &cfg, &tx, &mut cancel_rx)
            .await
    {
        if used_cli {
            return;
        }
    }

    let mut rdns_cache: HashMap<IpAddr, Option<String>> = HashMap::new();
    let mut reached_target = false;

    for hop in 1..=max_hops {
        let mut samples: [Option<RouteProbeSample>; 3] = [None, None, None];
        for (probe_idx, slot) in samples.iter_mut().enumerate() {
            let probe_fut = probe_single_hop(target_ip, hop, probe_idx as u8, &cfg);
            let mut sample = tokio::select! {
                _ = &mut cancel_rx => {
                    let _ = tx.send(RouteEvent::Cancelled);
                    return;
                }
                res = probe_fut => res,
            };

            if cfg.resolve_hostnames
                && let Some(addr) = sample.address
            {
                sample.hostname =
                    resolve_cached_hostname(&mut rdns_cache, addr, &mut cancel_rx).await;
            }
            if sample.reached {
                reached_target = true;
            }
            *slot = Some(sample);
        }

        let row = RouteHopRow {
            hop,
            probes: [
                samples[0]
                    .take()
                    .unwrap_or_else(RouteProbeSample::timed_out),
                samples[1]
                    .take()
                    .unwrap_or_else(RouteProbeSample::timed_out),
                samples[2]
                    .take()
                    .unwrap_or_else(RouteProbeSample::timed_out),
            ],
        };
        if tx.send(RouteEvent::HopCompleted(Box::new(row))).is_err() {
            return;
        }
        if reached_target {
            break;
        }
    }

    let _ = tx.send(RouteEvent::Finished {
        reached: reached_target,
    });
}

async fn resolve_cached_hostname(
    cache: &mut HashMap<IpAddr, Option<String>>,
    addr: IpAddr,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> Option<String> {
    if let Some(hit) = cache.get(&addr) {
        return hit.clone();
    }
    let resolved = tokio::select! {
        _ = cancel_rx => return None,
        res = tokio::time::timeout(Duration::from_millis(750), reverse_dns_lookup(addr)) => {
            res.ok().flatten()
        }
    };
    cache.insert(addr, resolved.clone());
    resolved
}

const fn platform_backend_name() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux UDP + IP_RECVERR (unprivileged)"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS DGRAM ICMP / traceroute"
    }
    #[cfg(windows)]
    {
        "Windows IpHelper (IcmpSendEcho2 TTL)"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        "Unix Traceroute"
    }
}

async fn probe_single_hop(
    target_ip: IpAddr,
    hop: u8,
    _probe_idx: u8,
    cfg: &RouteConfig,
) -> RouteProbeSample {
    #[cfg(unix)]
    {
        unix::trace_hop_probe(target_ip, hop, _probe_idx, cfg).await
    }
    #[cfg(windows)]
    {
        windows::trace_hop_probe(target_ip, hop, cfg).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn spawn_traceroute_cancels_cleanly() {
        let mut handle = spawn_traceroute(
            "192.0.2.1".to_string(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            RouteConfig {
                max_hops: 5,
                timeout: Duration::from_secs(2),
                resolve_hostnames: false,
                ..Default::default()
            },
        );
        // Should emit Started promptly, then stop cleanly when cancelled.
        let ev = tokio::time::timeout(Duration::from_secs(1), handle.rx.recv())
            .await
            .expect("Started event expected")
            .expect("channel open");
        assert!(matches!(ev, RouteEvent::Started { max_hops: 5, .. }));
        handle.cancel();
    }
}
