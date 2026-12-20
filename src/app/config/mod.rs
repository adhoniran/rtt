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

//! Application configuration (`rtt.cfg` INI reader/writer, defaults, and `[UdpPayloads]`).

mod ini_read;
mod ini_write;
mod udp_payloads_ini;

use crate::model::{
    AdvancedOptions, CustomMenuItem, PingOptions, SessionState, UdpPayloadProfile, ViewOptions,
};
use anyhow::Result;
use ini_read::parse_custom_menu_entry;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use udp_payloads_ini::{UdpPayloadDraft, finalize_udp_payload_drafts, parse_udp_payload_entry};

/// Complete persisted application configuration (`rtt.cfg` / INI format).
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Target host list, timing, TTL, DF, and source IP settings (`F4`).
    pub ping: PingOptions,
    /// Concurrency, lower-pane strategy, alerts, logging, and auto-export settings (`F9`).
    pub advanced: AdvancedOptions,
    /// Theme, typography, filtering, and visible column preferences.
    pub view: ViewOptions,
    /// Persisted window geometry, panel height, column widths, sort state, and collapsed groups.
    pub session: SessionState,
    /// User-defined context menu items parsed from `[CustomMenu]`.
    pub custom_menu: Vec<CustomMenuItem>,
    /// Reusable custom UDP payload profiles persisted in `[UdpPayloads]`.
    pub udp_payloads: Vec<UdpPayloadProfile>,
    /// Non-fatal warnings detected while parsing configuration sections (e.g. invalid UDP profiles).
    pub config_warnings: Vec<String>,
    /// Preserves unknown INI keys for round-trip compatibility and CLI overrides.
    pub raw_overrides: BTreeMap<String, String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            ping: PingOptions::default(),
            advanced: AdvancedOptions::default(),
            view: ViewOptions::default(),
            session: SessionState::default(),
            custom_menu: vec![
                CustomMenuItem {
                    index: 0,
                    caption: "Ping via Terminal".to_string(),
                    command: default_terminal_ping_command(),
                },
                CustomMenuItem {
                    index: 1,
                    caption: "-".to_string(),
                    command: String::new(),
                },
                CustomMenuItem {
                    index: 2,
                    caption: "Open HTTP".to_string(),
                    command: "http://%IPAddress%".to_string(),
                },
                CustomMenuItem {
                    index: 3,
                    caption: "Open HTTPS".to_string(),
                    command: "https://%HostName%".to_string(),
                },
            ],
            udp_payloads: Vec::new(),
            config_warnings: Vec::new(),
            raw_overrides: BTreeMap::new(),
        }
    }
}

fn default_terminal_ping_command() -> String {
    #[cfg(target_os = "windows")]
    {
        "cmd.exe /V:ON /K ping !RTT_IP_ADDRESS!".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        "ping -c 4 %IPAddress%".to_string()
    }
}

/// Resolves the default configuration file path:
/// 1. `rtt.cfg` next to executable if present (portable `NirSoft` mode).
/// 2. Otherwise OS config dir (`~/.config/rtt/rtt.cfg` or platform equivalent).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let portable = dir.join("rtt.cfg");
        if portable.exists() {
            return portable;
        }
    }
    if let Some(cfg_dir) = dirs::config_dir() {
        return cfg_dir.join("rtt").join("rtt.cfg");
    }
    PathBuf::from("rtt.cfg")
}

impl AppConfig {
    /// Loads configuration from `path`, falling back to defaults when missing or unreadable.
    #[must_use]
    pub fn load_or_default(path: &Path) -> Self {
        if !path.exists() {
            return Self::default();
        }
        match fs::read_to_string(path) {
            Ok(content) => Self::from_ini(&content),
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "Failed to read configuration file; using defaults"
                );
                Self::default()
            }
        }
    }

    /// Saves the configuration INI file to `path`.
    ///
    /// # Errors
    /// Returns an error if creating parent directories or writing the file fails.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, self.to_ini())?;
        Ok(())
    }

    /// Parses configuration from INI text, including `[CustomMenu]` and `[UdpPayloads]` entries.
    #[must_use]
    pub fn from_ini(content: &str) -> Self {
        let mut cfg = Self::default();
        let mut section = String::from("General");
        let mut custom_captions: BTreeMap<usize, String> = BTreeMap::new();
        let mut custom_commands: BTreeMap<usize, String> = BTreeMap::new();
        let mut has_custom_menu_section = false;
        let mut udp_drafts: BTreeMap<usize, UdpPayloadDraft> = BTreeMap::new();
        let mut has_udp_payloads_section = false;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_string();
                if section.eq_ignore_ascii_case("CustomMenu") {
                    has_custom_menu_section = true;
                } else if section.eq_ignore_ascii_case("UdpPayloads") {
                    has_udp_payloads_section = true;
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();

            if section.eq_ignore_ascii_case("CustomMenu") {
                parse_custom_menu_entry(key, val, &mut custom_captions, &mut custom_commands);
            } else if section.eq_ignore_ascii_case("UdpPayloads") {
                parse_udp_payload_entry(key, val, &mut udp_drafts);
            } else {
                cfg.apply_key_value(key, val);
            }
        }

        if has_custom_menu_section {
            cfg.custom_menu = (0..10)
                .filter_map(|idx| {
                    custom_captions.remove(&idx).map(|caption| CustomMenuItem {
                        index: idx,
                        caption,
                        command: custom_commands.remove(&idx).unwrap_or_default(),
                    })
                })
                .collect();
        }
        if has_udp_payloads_section {
            let (profiles, warnings) = finalize_udp_payload_drafts(udp_drafts);
            cfg.udp_payloads = profiles;
            cfg.config_warnings.extend(warnings);
        }

        cfg
    }

    /// Applies any `PingInfoView`/`rtt` `.cfg` key (also invoked by CLI `/Key value` overrides).
    pub fn apply_key_value(&mut self, key: &str, val: &str) {
        let k_lower = key.to_ascii_lowercase();
        if ini_read::apply_ping_key(&mut self.ping, &k_lower, val)
            || ini_read::apply_advanced_key(&mut self.advanced, &k_lower, val)
            || ini_read::apply_view_key(&mut self.view, &k_lower, val)
            || ini_read::apply_session_key(&mut self.session, &k_lower, val)
        {
            return;
        }
        self.raw_overrides.insert(key.to_string(), val.to_string());
    }

    /// Serializes the full configuration back into INI format.
    #[must_use]
    pub fn to_ini(&self) -> String {
        let mut s = String::new();
        ini_write::write_general_section(&self.ping, &mut s);
        ini_write::write_advanced_section(&self.advanced, &mut s);
        ini_write::write_view_section(&self.view, &mut s);
        ini_write::write_session_section(&self.session, &mut s);
        udp_payloads_ini::write_udp_payloads_section(&self.udp_payloads, &mut s);
        ini_write::write_custom_menu_and_overrides(&self.custom_menu, &self.raw_overrides, &mut s);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ColumnId, IpFamilyPreference, ThemeMode, UdpPayloadEncoding};

    #[test]
    fn roundtrip_ini_preserves_settings_and_custom_menu() {
        let mut cfg = AppConfig::default();
        cfg.ping.ping_timeout_ms = 3500;
        cfg.ping.hosts_text = "1.1.1.1 CF\n8.8.8.8 Google".to_string();
        cfg.ping.ip_family = IpFamilyPreference::Ipv6Only;
        cfg.ping.source_interface = Some("eth0".to_string());
        cfg.ping.source_ipv6 = Some("::1".to_string());
        cfg.ping.udp_custom_payload = "hex:deadbeef".to_string();
        cfg.ping.tcp_payload = "HEAD / HTTP/1.0\\r\\n\\r\\n".to_string();
        cfg.udp_payloads = vec![
            UdpPayloadProfile {
                name: "quic_probe".to_string(),
                port: Some(443),
                encoding: UdpPayloadEncoding::Hex,
                raw_data: "c00a0a0a0a08010203040506070808080706050403020100".to_string(),
                min_pad_bytes: Some(1200),
                description: "QUIC GREASE Initial (1200B padded)".to_string(),
            },
            UdpPayloadProfile {
                name: "status_ping".to_string(),
                port: Some(5000),
                encoding: UdpPayloadEncoding::Text,
                raw_data: r"PING\n".to_string(),
                min_pad_bytes: None,
                description: "Custom UDP Healthcheck".to_string(),
            },
        ];
        cfg.session.trace_max_hops = 20;
        cfg.session.trace_resolve_hostnames = false;
        cfg.view.theme_mode = ThemeMode::BlackBackground;
        cfg.custom_menu = vec![CustomMenuItem {
            index: 0,
            caption: "Trace".to_string(),
            command: "traceroute %IPAddress%".to_string(),
        }];
        cfg.session.window_size = [1440.0, 900.0];
        cfg.session.window_pos = Some([80.0, 60.0]);
        cfg.session.window_maximized = true;
        cfg.session.lower_pane_height = 280.0;
        cfg.session.sort_column = ColumnId::LastPingTime;
        cfg.session.sort_ascending = false;
        cfg.session.collapsed_groups.insert("Prod, US".to_string());
        cfg.session.column_widths.insert(ColumnId::HostName, 240.0);

        let ini = cfg.to_ini();
        let parsed = AppConfig::from_ini(&ini);
        assert_eq!(parsed.ping.ping_timeout_ms, 3500);
        assert_eq!(parsed.ping.hosts_text, "1.1.1.1 CF\n8.8.8.8 Google");
        assert_eq!(parsed.ping.ip_family, IpFamilyPreference::Ipv6Only);
        assert_eq!(parsed.ping.source_interface.as_deref(), Some("eth0"));
        assert_eq!(parsed.ping.source_ipv6.as_deref(), Some("::1"));
        assert_eq!(parsed.ping.udp_custom_payload, "hex:deadbeef");
        assert_eq!(parsed.ping.tcp_payload, "HEAD / HTTP/1.0\\r\\n\\r\\n");
        assert!(parsed.config_warnings.is_empty());
        assert_eq!(parsed.udp_payloads.len(), 2);
        assert_eq!(parsed.udp_payloads[0].name, "quic_probe");
        assert_eq!(parsed.udp_payloads[0].port, Some(443));
        assert_eq!(parsed.udp_payloads[0].encoding, UdpPayloadEncoding::Hex);
        assert_eq!(parsed.udp_payloads[0].min_pad_bytes, Some(1200));
        assert_eq!(parsed.udp_payloads[1].raw_data, r"PING\n");
        assert_eq!(parsed.session.trace_max_hops, 20);
        assert!(!parsed.session.trace_resolve_hostnames);
        assert_eq!(parsed.view.theme_mode, ThemeMode::BlackBackground);
        assert_eq!(parsed.custom_menu.len(), 1);
        assert_eq!(parsed.custom_menu[0].command, "traceroute %IPAddress%");
        assert_eq!(parsed.session.window_size, [1440.0, 900.0]);
        assert_eq!(parsed.session.window_pos, Some([80.0, 60.0]));
        assert!(parsed.session.window_maximized);
        assert!((parsed.session.lower_pane_height - 280.0).abs() < 0.2);
        assert_eq!(parsed.session.sort_column, ColumnId::LastPingTime);
        assert!(!parsed.session.sort_ascending);
        assert!(parsed.session.collapsed_groups.contains("Prod, US"));
        assert_eq!(
            parsed.session.column_widths.get(&ColumnId::HostName),
            Some(&240.0)
        );
    }

    #[test]
    fn skips_invalid_udp_payload_profiles_and_records_warnings() {
        let ini = "\
[UdpPayloads]
Profile0Name=bad_hex
Profile0Encoding=hex
Profile0Data=zz1
Profile1Name=bad_pad
Profile1Encoding=hex
Profile1Data=aa
Profile1PadTo=not_a_number
Profile2Name=good_prof
Profile2Port=5005
Profile2Encoding=text
Profile2Data=OK\\n
Profile2PadTo=64
Profile2Desc=Valid entry
";
        let parsed = AppConfig::from_ini(ini);
        assert_eq!(parsed.udp_payloads.len(), 1);
        assert_eq!(parsed.udp_payloads[0].name, "good_prof");
        assert_eq!(parsed.udp_payloads[0].min_pad_bytes, Some(64));
        assert_eq!(parsed.config_warnings.len(), 2);
    }
}
