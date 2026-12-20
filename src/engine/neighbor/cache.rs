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

//! In-memory TTL cache (`45s` hits / `15s` misses) for resolved neighbor MAC addresses.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAC_HIT_TTL: Duration = Duration::from_secs(45);
const MAC_MISS_TTL: Duration = Duration::from_secs(15);
const MAX_MAC_CACHE_ENTRIES: usize = 8_192;

#[derive(Debug, Clone)]
struct MacCacheEntry {
    mac: Option<String>,
    cached_at: Instant,
}

impl MacCacheEntry {
    fn is_fresh(&self, now: Instant) -> bool {
        let ttl = if self.mac.is_some() {
            MAC_HIT_TTL
        } else {
            MAC_MISS_TTL
        };
        now.saturating_duration_since(self.cached_at) < ttl
    }
}

#[derive(Debug, Default)]
pub(super) struct MacCache {
    entries: HashMap<IpAddr, MacCacheEntry>,
}

impl MacCache {
    pub(super) fn partition_fresh(
        &mut self,
        ips: &[IpAddr],
        now: Instant,
    ) -> (HashMap<IpAddr, String>, Vec<IpAddr>) {
        let mut hits = HashMap::new();
        let mut pending = Vec::new();
        let mut seen_pending = HashSet::new();

        for &ip in ips {
            if let Some(entry) = self.entries.get(&ip)
                && entry.is_fresh(now)
            {
                if let Some(mac) = &entry.mac {
                    hits.insert(ip, mac.clone());
                }
                continue;
            }
            if seen_pending.insert(ip) {
                pending.push(ip);
            }
        }

        (hits, pending)
    }

    pub(super) fn record_batch(
        &mut self,
        queried: &[IpAddr],
        resolved: &HashMap<IpAddr, String>,
        now: Instant,
    ) {
        if self.entries.len() + queried.len() > MAX_MAC_CACHE_ENTRIES {
            self.entries.retain(|_, entry| entry.is_fresh(now));
            if self.entries.len() + queried.len() > MAX_MAC_CACHE_ENTRIES {
                self.entries.clear();
            }
        }
        for &ip in queried {
            self.entries.insert(
                ip,
                MacCacheEntry {
                    mac: resolved.get(&ip).cloned(),
                    cached_at: now,
                },
            );
        }
    }
}

pub(super) fn global_mac_cache() -> &'static Mutex<MacCache> {
    static CACHE: OnceLock<Mutex<MacCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(MacCache::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn mac_cache_caches_hits_misses_and_expires_after_ttl() {
        let mut cache = MacCache::default();
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let public_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let t0 = Instant::now();

        let mut fresh = HashMap::new();
        fresh.insert(lan_ip, "AA:BB:CC:DD:EE:FF".to_string());
        cache.record_batch(&[lan_ip, public_ip], &fresh, t0);

        let (hits_now, pending_now) = cache.partition_fresh(&[lan_ip, public_ip, lan_ip], t0);
        assert_eq!(
            hits_now.get(&lan_ip).map(String::as_str),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert!(!hits_now.contains_key(&public_ip));
        assert!(pending_now.is_empty());

        // Miss expires at 15s while hit stays warm until 45s.
        let t_20s = t0 + Duration::from_secs(20);
        let (hits_20s, pending_20s) = cache.partition_fresh(&[lan_ip, public_ip], t_20s);
        assert!(hits_20s.contains_key(&lan_ip));
        assert_eq!(pending_20s, vec![public_ip]);

        let t_50s = t0 + Duration::from_secs(50);
        let (hits_50s, pending_50s) = cache.partition_fresh(&[lan_ip, public_ip], t_50s);
        assert!(hits_50s.is_empty());
        assert_eq!(pending_50s, vec![lan_ip, public_ip]);
    }
}
