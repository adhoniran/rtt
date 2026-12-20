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

//! Single-pass `%ColumnVar%` template substitution, URL encoding, and `RTT_*` environment export.

use crate::model::{ColumnId, HostState};
use std::fmt::Write as _;

impl HostState {
    /// Looks up the unescaped value of a single variable placeholder name (without `%`).
    #[must_use]
    pub fn lookup_command_var(&self, name: &str, high_res: bool) -> Option<String> {
        match name {
            "PingStatus" => Some(self.last_ping_status.clone()),
            "HostDescription" => Some(self.spec.description.clone()),
            "ip" => Some(self.ip_address.map_or_default(|ip| ip.to_string())),
            "host" => Some(self.host_name_display.clone()),
            _ => ColumnId::all()
                .into_iter()
                .find(|col| col.var_name() == name)
                .map(|col| self.format_column(col, high_res)),
        }
    }

    /// Returns `true` when `template` contains any recognized `%Var%` placeholder.
    #[must_use]
    pub fn contains_command_var(template: &str) -> bool {
        let mut idx = 0;
        let bytes = template.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == b'%'
                && let Some(rel_end) = template[idx + 1..].find('%')
            {
                let token = &template[idx + 1..idx + 1 + rel_end];
                if is_known_command_var(token) {
                    return true;
                }
            }
            idx += 1;
        }
        false
    }

    /// Replaces recognized `%Var%` placeholders in a single pass using `transform`.
    fn replace_vars_with(
        &self,
        template: &str,
        high_res: bool,
        mut transform: impl FnMut(&str) -> String,
    ) -> String {
        let mut out = String::with_capacity(template.len());
        let mut cursor = 0;
        while let Some(rel_start) = template[cursor..].find('%') {
            let pct_start = cursor + rel_start;
            out.push_str(&template[cursor..pct_start]);
            if let Some(rel_end) = template[pct_start + 1..].find('%') {
                let token_end = pct_start + 1 + rel_end;
                let name = &template[pct_start + 1..token_end];
                if let Some(raw) = self.lookup_command_var(name, high_res) {
                    out.push_str(&transform(&raw));
                    cursor = token_end + 1;
                    continue;
                }
            }
            out.push('%');
            cursor = pct_start + 1;
        }
        out.push_str(&template[cursor..]);
        out
    }

    /// Expands `%ColumnVar%` placeholders safely inside a pre-tokenized command argument.
    #[must_use]
    pub fn expand_command_arg(&self, arg_template: &str, high_res: bool) -> String {
        self.replace_vars_with(arg_template, high_res, sanitize_external_value)
    }

    /// Expands `%ColumnVar%` placeholders inside a URL template using URL-component percent-encoding.
    #[must_use]
    pub fn expand_url_template(&self, url_template: &str, high_res: bool) -> String {
        self.replace_vars_with(url_template, high_res, sanitize_url_component)
    }

    /// Expands `%ColumnVar%` placeholders inside external command templates (sanitizing control characters).
    #[must_use]
    pub fn expand_command_vars(&self, template: &str, high_res: bool) -> String {
        self.replace_vars_with(template, high_res, sanitize_external_value)
    }

    /// Exports sanitized host fields as `RTT_*` environment variable pairs for child processes.
    #[must_use]
    pub fn command_env_vars(&self, high_res: bool) -> Vec<(&'static str, String)> {
        ColumnId::all()
            .into_iter()
            .map(|col| {
                (
                    col.env_var_name(),
                    sanitize_external_value(&self.format_column(col, high_res)),
                )
            })
            .collect()
    }
}

fn is_known_command_var(name: &str) -> bool {
    matches!(name, "PingStatus" | "HostDescription" | "ip" | "host")
        || ColumnId::all()
            .into_iter()
            .any(|col| col.var_name() == name)
}

fn sanitize_external_value(raw: &str) -> String {
    raw.chars().filter(|&c| !c.is_control()).collect()
}

fn sanitize_url_component(raw: &str) -> String {
    let cleaned = sanitize_external_value(raw);
    let mut encoded = String::with_capacity(cleaned.len());
    for byte in cleaned.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':' | b'~') {
            encoded.push(*byte as char);
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProtocolKind, TargetSpec};

    #[test]
    fn command_vars_sanitize_controls_avoid_double_expansion_and_encode_urls() {
        let spec = TargetSpec {
            order: 1,
            raw_input: "1.1.1.1".into(),
            host: "1.1.1.1".into(),
            initial_ip: Some("1.1.1.1".parse().unwrap()),
            scope_zone: None,
            protocol: ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "ops\r\n&|?#@".into(),
            group: None,
        };
        let mut host = HostState::new(spec);
        host.host_name_display = "evil%IPAddress%\n;rm -rf /@evil.com?x=1#y".into();

        // Single-pass prevents `%IPAddress%` inside `host_name_display` from re-expanding,
        // and strips ASCII control characters (`\r`, `\n`).
        let expanded = host.expand_command_arg("host=%HostName% ip=%IPAddress% 100%", true);
        assert_eq!(
            expanded,
            "host=evil%IPAddress%;rm -rf /@evil.com?x=1#y ip=1.1.1.1 100%"
        );

        let url =
            host.expand_url_template("https://%IPAddress%/q?h=%HostName%&d=%Description%", true);
        assert!(url.starts_with(
            "https://1.1.1.1/q?h=evil%25IPAddress%25%3Brm%20-rf%20%2F%40evil.com%3Fx%3D1%23y&d=ops%26%7C%3F%23%40"
        ));

        let envs = host.command_env_vars(true);
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "RTT_HOSTNAME" && !v.contains('\n'))
        );
        assert!(
            envs.iter()
                .any(|(k, v)| *k == "RTT_IP_ADDRESS" && v == "1.1.1.1")
        );
        assert!(HostState::contains_command_var("echo %HostName%"));
        assert!(!HostState::contains_command_var("echo 50% done 100%"));
    }
}
