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

//! Shell-free external command tokenization, placeholder validation, `RTT_*` env injection, and browser URL opening.

use crate::model::HostState;
use tokio::sync::mpsc;

/// Tokenized external command ready for direct OS process execution without spawning a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedExternalCommand {
    /// Program executable name or path (`tokens[0]`).
    pub program: String,
    /// Pre-tokenized arguments with `%Var%` placeholders expanded inside each isolated slot.
    pub args: Vec<String>,
    /// Sanitized `RTT_*` environment variables passed to the spawned child process.
    pub env_vars: Vec<(&'static str, String)>,
}

/// Parses and validates an external command template for `host`, separating arguments
/// *before* expanding `%Var%` placeholders and rejecting unsafe interpreter interpolation.
///
/// # Errors
///
/// Returns a descriptive error when quotes/escapes are malformed, the command is empty,
/// `%Var%` appears in the executable name (`tokens[0]`), or `%Var%` is passed into a
/// shell/script interpreter (`sh`, `bash`, `cmd.exe`, `.bat`, `.cmd`, `powershell`, etc.).
pub fn prepare_external_command(
    template: &str,
    host: &HostState,
    high_res: bool,
) -> Result<PreparedExternalCommand, String> {
    let tokens = split_command_tokens(template.trim())?;
    let program = &tokens[0];
    if HostState::contains_command_var(program) {
        return Err(
            "Command blocked for security: executable path must not contain %Variable% placeholders"
                .to_string(),
        );
    }

    let arg_templates = &tokens[1..];
    if is_shell_or_batch_program(program)
        && arg_templates
            .iter()
            .any(|arg| HostState::contains_command_var(arg))
    {
        return Err(
            "Command blocked for security: do not use %Variable% placeholders in shells or .bat/.cmd scripts; use RTT_* environment variables (e.g. $RTT_HOSTNAME)"
                .to_string(),
        );
    }

    let args = arg_templates
        .iter()
        .map(|arg| host.expand_command_arg(arg, high_res))
        .collect();
    Ok(PreparedExternalCommand {
        program: program.clone(),
        args,
        env_vars: host.command_env_vars(high_res),
    })
}

/// Spawns a pre-validated [`PreparedExternalCommand`] directly via OS `Command::new`/`args`
/// without invoking `sh -c` or `cmd.exe /C`, forwarding spawn errors to `notice_tx`.
pub fn spawn_prepared_command(
    prepared: PreparedExternalCommand,
    notice_tx: Option<mpsc::UnboundedSender<String>>,
) {
    tokio::spawn(async move {
        let mut cmd = tokio::process::Command::new(&prepared.program);
        cmd.args(&prepared.args);
        for (key, val) in &prepared.env_vars {
            cmd.env(key, val);
        }
        if let Err(err) = cmd.spawn() {
            tracing::warn!(
                program = %prepared.program,
                error = %err,
                "Failed to spawn configured external command"
            );
            if let Some(tx) = notice_tx {
                let _ = tx.send(format!("Failed to execute '{}': {err}", prepared.program));
            }
        }
    });
}

/// Executes a `[CustomMenu]` action (`http(s)://...` / URLs via OS browser with encoded host fields,
/// or external commands tokenized without shell invocation), forwarding background errors to `notice_tx`.
///
/// # Errors
///
/// Returns an error message when command parsing fails, unsafe shell interpolation is blocked,
/// or opening a URL in the system browser fails.
pub fn run_custom_menu_action_for_host(
    template: &str,
    host: &HostState,
    high_res: bool,
    notice_tx: Option<mpsc::UnboundedSender<String>>,
) -> Result<(), String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("file://")
    {
        let expanded_url = host.expand_url_template(trimmed, high_res);
        if expanded_url.chars().any(char::is_control) {
            return Err("URL blocked because it contains control characters".to_string());
        }
        if let Err(err) = webbrowser::open(&expanded_url) {
            tracing::warn!(url = %expanded_url, error = %err, "Failed to open URL in browser");
            return Err(format!("Failed to open URL '{expanded_url}': {err}"));
        }
        return Ok(());
    }

    let prepared = prepare_external_command(trimmed, host, high_res).inspect_err(|err| {
        tracing::warn!(reason = %err, "Custom command blocked");
    })?;
    spawn_prepared_command(prepared, notice_tx);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenQuote {
    Unquoted,
    Single,
    Double,
}

fn handle_unquoted_backslash(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    current: &mut String,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if chars.peek() == Some(&'"') {
            current.push('"');
            chars.next();
        } else {
            // Preserve Windows path separators such as `C:\Tools\alert.exe`.
            current.push('\\');
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let Some(escaped) = chars.next() else {
            return Err("Trailing incomplete backslash at end of command".to_string());
        };
        current.push(escaped);
        Ok(())
    }
}

fn split_command_tokens(template: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote = TokenQuote::Unquoted;
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            TokenQuote::Unquoted => {
                if ch.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if ch == '"' {
                    quote = TokenQuote::Double;
                    in_token = true;
                } else if ch == '\'' {
                    quote = TokenQuote::Single;
                    in_token = true;
                } else if ch == '\\' {
                    in_token = true;
                    handle_unquoted_backslash(&mut chars, &mut current)?;
                } else {
                    in_token = true;
                    current.push(ch);
                }
            }
            TokenQuote::Single => {
                if ch == '\'' {
                    quote = TokenQuote::Unquoted;
                } else {
                    current.push(ch);
                }
            }
            TokenQuote::Double => {
                if ch == '"' {
                    quote = TokenQuote::Unquoted;
                } else if ch == '\\' && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    current.push(ch);
                }
            }
        }
    }

    if quote != TokenQuote::Unquoted {
        return Err("External command has unclosed quotes".to_string());
    }
    if in_token {
        tokens.push(current);
    }
    if tokens.is_empty() || tokens[0].is_empty() {
        return Err("External command is empty".to_string());
    }
    Ok(tokens)
}

fn is_shell_or_batch_program(program: &str) -> bool {
    let file_name = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    if matches!(
        file_name.as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "fish"
            | "ksh"
            | "ash"
            | "csh"
            | "tcsh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
            | "wscript"
            | "wscript.exe"
            | "cscript"
            | "cscript.exe"
    ) {
        return true;
    }

    matches!(
        file_name.rsplit_once('.').map(|(_, ext)| ext),
        Some("bat" | "cmd" | "btm" | "vbs" | "js")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn malicious_test_host() -> HostState {
        let spec = crate::model::TargetSpec {
            order: 1,
            raw_input: "1.1.1.1".into(),
            host: "1.1.1.1".into(),
            initial_ip: Some("1.1.1.1".parse().unwrap()),
            scope_zone: None,
            protocol: crate::model::ProtocolKind::Icmp,
            udp_payload_spec: None,
            description: "edge; & | $(whoami)".into(),
            group: None,
        };
        let mut host = HostState::new(spec);
        host.host_name_display = "evil\"; rm -rf ~ && $(id)\n".into();
        host
    }

    #[test]
    fn prepare_external_command_isolates_args_and_blocks_shell_interpolation() {
        let host = malicious_test_host();

        let prepared = prepare_external_command(
            "notify-send \"Ping failed\" \"Host: %HostName%\"",
            &host,
            true,
        )
        .unwrap();
        assert_eq!(prepared.program, "notify-send");
        assert_eq!(
            prepared.args,
            vec!["Ping failed", "Host: evil\"; rm -rf ~ && $(id)"]
        );
        assert!(
            prepared
                .env_vars
                .iter()
                .any(|(k, v)| *k == "RTT_HOSTNAME" && v == "evil\"; rm -rf ~ && $(id)")
        );

        for blocked in [
            "sh -c \"echo %HostName%\"",
            "/bin/bash -c 'ping %IPAddress%'",
            "cmd.exe /C ping %IPAddress%",
            "powershell.exe -Command \"echo %HostName%\"",
            "C:\\scripts\\alert.bat %HostName%",
            "deploy.cmd \"%Description%\"",
            "%HostName% --flag",
            "notify-send \"unclosed quote",
        ] {
            assert!(
                prepare_external_command(blocked, &host, true).is_err(),
                "expected template to be rejected: {blocked}"
            );
        }

        // Safe env-var usage in explicit shells remains permitted.
        assert!(prepare_external_command("sh -c 'echo \"$RTT_HOSTNAME\"'", &host, true).is_ok());
        assert!(
            prepare_external_command("cmd.exe /V:ON /K ping !RTT_IP_ADDRESS!", &host, true).is_ok()
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn prepare_external_command_preserves_windows_backslashes() {
        let host = malicious_test_host();
        let prepared =
            prepare_external_command("C:\\Tools\\alert.exe \"%IPAddress%\"", &host, true).unwrap();
        assert_eq!(prepared.program, "C:\\Tools\\alert.exe");
        assert_eq!(prepared.args, vec!["1.1.1.1"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_prepared_command_passes_rtt_env_safely() {
        use std::time::Duration;
        let host = malicious_test_host();
        let out_path = std::env::temp_dir().join(format!("rtt_env_cmd_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&out_path);
        let template = format!(
            "sh -c 'printf \"%s|%s\" \"$RTT_HOSTNAME\" \"$RTT_IP_ADDRESS\" > \"$1\"' _ '{}'",
            out_path.display()
        );
        let prepared = prepare_external_command(&template, &host, true).unwrap();
        spawn_prepared_command(prepared, None);

        for _ in 0..40 {
            if out_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let body = std::fs::read_to_string(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(body, "evil\"; rm -rf ~ && $(id)|1.1.1.1");
    }
}
