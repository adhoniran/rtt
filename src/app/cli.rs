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

use crate::config::{AppConfig, default_config_path};
use crate::export::ExportFormat;
use crate::i18n::default_lang_file_path;
use std::path::PathBuf;
use std::time::Duration;

/// Parsed CLI directive supporting both `PingInfoView` `/Flag` and `--flag` syntax.
#[derive(Debug)]
pub struct CliAction {
    /// Active configuration file path (`rtt.cfg` or `/cfg <file>` override).
    pub config_path: PathBuf,
    /// `true` when configuration was loaded from an explicit external `/cfg` file.
    pub external_config_used: bool,
    /// Loaded configuration with all CLI `/<Key> <value>` overrides applied.
    pub config: AppConfig,
    /// Non-fatal or CLI-fatal error message when `/loadfile` could not be read.
    pub load_file_error: Option<String>,
    /// Fatal CLI validation error (for example malformed `--stop-after`).
    pub cli_error: Option<String>,
    /// Headless export target format and output path when an export switch was provided.
    pub headless_export: Option<(ExportFormat, PathBuf)>,
    /// Destination path when `/savelangfile` was requested.
    pub save_lang_file: Option<PathBuf>,
    /// Whether `-h`, `--help`, or `/?` was passed.
    pub show_help: bool,
    /// Whether `-v` or `--version` was passed.
    pub show_version: bool,
    /// Duration limit from `--stop-after <N>s` (or `None` if cycle-based or unlimited).
    pub stop_after_duration: Option<Duration>,
    /// Sweep/cycle limit from `--stop-after <N>`.
    pub stop_after_cycles: Option<u64>,
}

const EXPORT_FLAG_MAP: &[(&str, ExportFormat)] = &[
    ("stext", ExportFormat::Text),
    ("stab", ExportFormat::Tab),
    ("scomma", ExportFormat::Csv),
    ("stabular", ExportFormat::Tabular),
    ("shtml", ExportFormat::HtmlHorizontal),
    ("sverhtml", ExportFormat::HtmlVertical),
    ("sxml", ExportFormat::Xml),
    ("sjson", ExportFormat::Json),
];

#[derive(Default)]
struct CliParseState {
    load_file: Option<PathBuf>,
    headless_export: Option<(ExportFormat, PathBuf)>,
    save_lang_file: Option<PathBuf>,
    show_help: bool,
    show_version: bool,
    stop_after_duration: Option<Duration>,
    stop_after_cycles: Option<u64>,
    cli_error: Option<String>,
    overrides: Vec<(String, String)>,
}

impl CliParseState {
    /// Consumes the CLI token at `idx` and returns how many tokens were consumed (`1` or `2`).
    fn consume_arg(&mut self, args: &[String], idx: usize) -> usize {
        let raw = &args[idx];
        let key = normalize_flag(raw);
        let (flag_name, inline_val) = match key.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (key.as_str(), None),
        };

        match flag_name {
            "h" | "help" | "?" => {
                self.show_help = true;
                1
            }
            "v" | "version" => {
                self.show_version = true;
                1
            }
            "4" | "ipv4" => {
                self.overrides
                    .push(("ipfamily".to_string(), "1".to_string()));
                1
            }
            "6" | "ipv6" => {
                self.overrides
                    .push(("ipfamily".to_string(), "2".to_string()));
                1
            }
            "i" | "interface" => {
                if let Some(val) = inline_val {
                    self.overrides
                        .push(("sourceinterface".to_string(), val.to_string()));
                    1
                } else if let Some(val) = args.get(idx + 1) {
                    self.overrides
                        .push(("sourceinterface".to_string(), val.clone()));
                    2
                } else {
                    self.cli_error =
                        Some("Missing interface name for --interface / -i".to_string());
                    1
                }
            }
            "stop-after" | "stopafter" => self.consume_stop_after(args, idx, inline_val),
            "udp-payload" | "udppayload" | "udpcustompayload" => {
                self.consume_key_override("udpcustompayload", args, idx, inline_val)
            }
            "tcp-payload" | "tcppayload" => {
                self.consume_key_override("tcppayload", args, idx, inline_val)
            }
            "cfg" => usize::from(inline_val.is_none() && args.get(idx + 1).is_some()) + 1,
            "loadfile" => {
                if let Some(val) = inline_val {
                    self.load_file = Some(PathBuf::from(val));
                    1
                } else if let Some(val) = args.get(idx + 1) {
                    self.load_file = Some(PathBuf::from(val));
                    2
                } else {
                    1
                }
            }
            "savelangfile" => {
                if let Some(val) = inline_val {
                    self.save_lang_file = Some(PathBuf::from(val));
                    return 1;
                }
                if let Some(next) = args.get(idx + 1)
                    && !is_flag(next)
                {
                    self.save_lang_file = Some(PathBuf::from(next));
                    return 2;
                }
                self.save_lang_file = Some(default_lang_file_path());
                1
            }
            _ => self.consume_export_or_override(args, idx, raw, key),
        }
    }

    fn consume_key_override(
        &mut self,
        cfg_key: &str,
        args: &[String],
        idx: usize,
        inline_val: Option<&str>,
    ) -> usize {
        if let Some(val) = inline_val {
            self.overrides.push((cfg_key.to_string(), val.to_string()));
            1
        } else if let Some(val) = args.get(idx + 1) {
            self.overrides.push((cfg_key.to_string(), val.clone()));
            2
        } else {
            self.cli_error = Some(format!("Missing value for flag '{}'", args[idx]));
            1
        }
    }

    fn consume_stop_after(
        &mut self,
        args: &[String],
        idx: usize,
        inline_val: Option<&str>,
    ) -> usize {
        let (raw_val, consumed) = match inline_val {
            Some(v) => (Some(v), 1),
            None => match args.get(idx + 1) {
                Some(v) => (Some(v.as_str()), 2),
                None => (None, 1),
            },
        };
        let Some(val) = raw_val else {
            self.cli_error =
                Some("Missing value for --stop-after (expected <N> or <N>s)".to_string());
            return consumed;
        };
        match parse_stop_after_value(val) {
            Ok((dur, cycles)) => {
                self.stop_after_duration = dur;
                self.stop_after_cycles = cycles;
            }
            Err(err) => self.cli_error = Some(err),
        }
        consumed
    }

    fn consume_export_or_override(
        &mut self,
        args: &[String],
        idx: usize,
        raw: &str,
        key: String,
    ) -> usize {
        if let Some(&(_, fmt)) = EXPORT_FLAG_MAP.iter().find(|&&(flag, _)| flag == key) {
            if let Some(val) = args.get(idx + 1) {
                self.headless_export = Some((fmt, PathBuf::from(val)));
                return 2;
            }
            return 1;
        }
        if is_flag(raw) {
            if let Some((cfg_key, cfg_val)) = key.split_once('=') {
                self.overrides
                    .push((cfg_key.to_string(), cfg_val.to_string()));
                return 1;
            }
            if let Some(val) = args.get(idx + 1) {
                self.overrides.push((key, val.clone()));
                return 2;
            }
            // Bare boolean switch (e.g. `/BlackBackground`) implies enabled (`1`).
            self.overrides.push((key, "1".to_string()));
        }
        1
    }
}

/// Parses CLI flags (`/Flag` or `--flag`), loads config overrides, and determines the execution mode.
#[must_use]
pub fn parse_cli_args(args: &[String]) -> CliAction {
    let cfg_override = find_cfg_override(args);
    let external_config_used = cfg_override.as_ref().is_some_and(|p| p.exists());
    let config_path = cfg_override.unwrap_or_else(default_config_path);
    let mut config = AppConfig::load_or_default(&config_path);
    let mut state = CliParseState::default();

    let mut idx = 1;
    while idx < args.len() {
        idx += state.consume_arg(args, idx);
    }

    let mut load_file_error = None;
    if let Some(path) = state.load_file {
        match std::fs::read_to_string(&path) {
            Ok(content) => config.ping.hosts_text = content,
            Err(err) => {
                let msg = format!("Failed to read host list '{}': {err}", path.display());
                tracing::warn!("{msg}");
                load_file_error = Some(msg);
            }
        }
    }

    for (key, val) in state.overrides {
        config.apply_key_value(&key, &val);
    }

    if let Some(cycles) = state.stop_after_cycles {
        config.ping.number_of_pings = cycles;
        config.ping.ping_every = true;
    }

    CliAction {
        config_path,
        external_config_used,
        config,
        load_file_error,
        cli_error: state.cli_error,
        headless_export: state.headless_export,
        save_lang_file: state.save_lang_file,
        show_help: state.show_help,
        show_version: state.show_version,
        stop_after_duration: state.stop_after_duration,
        stop_after_cycles: state.stop_after_cycles,
    }
}

fn parse_stop_after_value(raw: &str) -> Result<(Option<Duration>, Option<u64>), String> {
    let trimmed = raw.trim();
    if let Some(secs_str) = trimmed
        .strip_suffix('s')
        .or_else(|| trimmed.strip_suffix('S'))
    {
        let secs = secs_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("Invalid --stop-after duration '{raw}' (expected 1s..86400s)"))?;
        if !(1..=86_400).contains(&secs) {
            return Err(format!(
                "Invalid --stop-after duration '{raw}' (must be between 1s and 86400s)"
            ));
        }
        return Ok((Some(Duration::from_secs(secs)), None));
    }

    let cycles = trimmed
        .parse::<u64>()
        .map_err(|_| format!("Invalid --stop-after count '{raw}' (expected 1..1000000 or <N>s)"))?;
    if !(1..=1_000_000).contains(&cycles) {
        return Err(format!(
            "Invalid --stop-after count '{raw}' (must be between 1 and 1000000)"
        ));
    }
    Ok((None, Some(cycles)))
}

fn find_cfg_override(args: &[String]) -> Option<PathBuf> {
    let mut idx = 1;
    while idx < args.len() {
        if normalize_flag(&args[idx]) == "cfg"
            && let Some(val) = args.get(idx + 1)
        {
            return Some(PathBuf::from(val));
        }
        idx += 1;
    }
    None
}

fn is_flag(arg: &str) -> bool {
    if arg.starts_with("--") || arg.starts_with('-') {
        return true;
    }
    if let Some(rest) = arg.strip_prefix('/') {
        // Distinguish `/FlagName` from Unix absolute paths like `/tmp/lang.ini`.
        return !rest.is_empty()
            && !rest.contains('/')
            && !rest.contains('\\')
            && !rest.contains('.');
    }
    false
}

fn normalize_flag(arg: &str) -> String {
    arg.trim_start_matches('/')
        .trim_start_matches('-')
        .to_ascii_lowercase()
}

/// Prints the command-line usage reference to stdout.
pub fn print_help() {
    println!(
        "\
RTT - Cross-platform Rust + Tokio Multi-Host Ping Monitor (PingInfoView v3.25 compatible)

Usage:
  rtt [options]

Headless single/timed export options:
  /stext <file>            Save results to plain text file
  /stab <file>             Save results to tab-delimited file
  /scomma <file>           Save results to comma-delimited CSV file
  /stabular <file>         Save results to aligned tabular text file
  /shtml <file>            Save results to horizontal HTML report
  /sverhtml <file>         Save results to vertical HTML report
  /sxml <file>             Save results to XML file
  /sjson <file>            Save results to JSON file
  --stop-after <N|Ns>      Stop after N sweeps or N seconds (e.g. 5 or 30s)

Configuration & input options:
  /loadfile <file>         Load hostnames / IPs / CIDR / Group list from file
  /cfg <file>              Use an alternate rtt.cfg configuration file
  /savelangfile [file]     Generate rtt_lng.ini translation template and exit
  /PingTimeout <ms>        Ping timeout in milliseconds
  /PingEvery <0|1>         Enable (1) or disable (0) periodic pinging
  /PingEverySeconds <sec>  Interval in seconds between sweeps
  /IPHostDescFormat <0|1>  Enable (1) or disable (0) IP-Host Description & Group format
  -4, --ipv4, /ipv4        Restrict name resolution and probes to IPv4
  -6, --ipv6, /ipv6        Restrict name resolution and probes to IPv6
  -i, --interface <name>   Bind outgoing probes to a specific network interface
  /UdpPayload <data>       Default UDP payload ('hex:...' or escaped text)
  /TcpPayload <data>       Optional TCP payload written after handshake
  /<CfgKey> <value>        Override any rtt.cfg key (e.g. /BlackBackground 1)
  -v, --version            Show version and license information
  -h, --help, /?           Show this help message
"
    );
}

/// Returns the formatted `--version` banner including platform and license summary.
#[must_use]
pub fn version_banner() -> String {
    format!(
        "RTT v{} ({}/{})\nCopyright (C) 2027 Adhoniran Gomes\nLicense GPL-3.0-only: GNU General Public License version 3 only.\nThis program comes with ABSOLUTELY NO WARRANTY.",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// Prints version, target platform, and `GPL-3.0-only` warranty notice to stdout.
pub fn print_version() {
    println!("{}", version_banner());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_and_stop_after_variants() {
        let ver = parse_cli_args(&["rtt".into(), "--version".into()]);
        assert!(ver.show_version);
        assert!(ver.cli_error.is_none());

        let dur = parse_cli_args(&["rtt".into(), "--stop-after".into(), "30s".into()]);
        assert_eq!(dur.stop_after_duration, Some(Duration::from_secs(30)));
        assert_eq!(dur.stop_after_cycles, None);
        assert!(dur.cli_error.is_none());

        let cnt = parse_cli_args(&["rtt".into(), "/StopAfter=4".into()]);
        assert_eq!(cnt.stop_after_duration, None);
        assert_eq!(cnt.stop_after_cycles, Some(4));
        assert_eq!(cnt.config.ping.number_of_pings, 4);
        assert!(cnt.cli_error.is_none());

        let bad = parse_cli_args(&["rtt".into(), "--stop-after".into(), "0s".into()]);
        assert!(bad.cli_error.is_some());
    }
}
