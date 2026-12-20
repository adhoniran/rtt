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

//! End-to-end tests covering Tokio ICMP/TCP sweeps, CLI flag overrides, and binary exports.

use rtt::cli::parse_cli_args;
use rtt::config::AppConfig;
use rtt::engine::run_one_shot_sweep;
use rtt::model::{LowerPaneMode, ProtocolKind};
use std::path::PathBuf;
use std::process::Command;
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn tokio_sweep_tcp_open_closed_and_icmp_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral tcp listener");
    let open_port = listener.local_addr().unwrap().port();

    // Reserve and drop a second ephemeral port so connections to it fail promptly.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let mut cfg = AppConfig::default();
    cfg.ping.ping_timeout_ms = 1200;
    cfg.ping.ip_host_desc_format = true;
    cfg.ping.hosts_text = format!(
        "# ignored\nGroup: Loopback\n127.0.0.1 ICMPv4\n127.0.0.1:{open_port} TCP Open\n127.0.0.1:{closed_port} TCP Closed\n"
    );

    let hosts = run_one_shot_sweep(&cfg).await;
    accept_task.abort();

    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[0].spec.protocol, ProtocolKind::Icmp);
    assert_eq!(hosts[0].spec.group.as_deref(), Some("Loopback"));
    assert_eq!(hosts[0].total_sent_pings, 1);
    assert!(hosts[0].last_ping_succeeded.is_some());
    if hosts[0].last_ping_succeeded == Some(true) {
        assert!(hosts[0].last_ping_time_us.is_some());
    } else {
        assert!(!hosts[0].last_ping_status.trim().is_empty());
    }

    assert_eq!(hosts[1].spec.protocol, ProtocolKind::Tcp(open_port));
    assert_eq!(
        hosts[1].last_ping_succeeded,
        Some(true),
        "loopback TCP open failed: {}",
        hosts[1].last_ping_status
    );
    assert_eq!(
        hosts[1].ip_address,
        Some("127.0.0.1".parse().expect("valid ipv4 literal"))
    );
    assert!(hosts[1].last_ping_time_us.is_some());

    assert_eq!(hosts[2].spec.protocol, ProtocolKind::Tcp(closed_port));
    assert_eq!(hosts[2].last_ping_succeeded, Some(false));
    assert_eq!(hosts[2].consecutive_failed_display, 1);

    // Variable expansion check using resolved runtime hostname (portable across Linux/Windows/macOS).
    let expanded = hosts[1].expand_command_vars("host=%HostName% desc=%Description%", true);
    assert_eq!(
        expanded,
        format!("host={} desc=TCP Open", hosts[1].host_name_display)
    );
}

#[test]
fn cli_overrides_and_savelangfile_parse() {
    let lang_out = std::env::temp_dir().join("test_rtt_lng.ini");
    let lang_out_str = lang_out.to_string_lossy().into_owned();
    let args = vec![
        "rtt".into(),
        "/PingTimeout".into(),
        "1500".into(),
        "/PingEvery".into(),
        "0".into(),
        "/PingEverySeconds".into(),
        "15".into(),
        "/IPHostDescFormat".into(),
        "1".into(),
        "/BlackBackground".into(),
        "1".into(),
        "/savelangfile".into(),
        lang_out_str,
    ];
    let parsed = parse_cli_args(&args);
    assert_eq!(parsed.config.ping.ping_timeout_ms, 1500);
    assert!(!parsed.config.ping.ping_every);
    assert_eq!(parsed.config.ping.ping_every_seconds, 15);
    assert!(parsed.config.ping.ip_host_desc_format);
    assert_eq!(
        parsed.config.view.theme_mode,
        rtt::model::ThemeMode::BlackBackground
    );
    assert_eq!(parsed.save_lang_file, Some(lang_out));
    let _ = LowerPaneMode::StatusChangesOnly;
}

#[test]
fn binary_cli_exports_all_formats_and_langfile() {
    let bin = env!("CARGO_BIN_EXE_rtt");
    let dir = TempDirGuard::new("rtt_e2e_test");

    let tcp_server = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp test server");
    let port = tcp_server.local_addr().unwrap().port();
    let server_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = std::sync::Arc::clone(&server_stop);
    let _ = tcp_server.set_nonblocking(true);
    let server_thread = std::thread::spawn(move || {
        while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((_stream, _addr)) = tcp_server.accept() {}
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let hosts_file = dir.0.join("hosts.txt");
    std::fs::write(
        &hosts_file,
        format!("Group: Local\n127.0.0.1:{port} LoopbackTcp\n"),
    )
    .unwrap();

    let lang_file = dir.0.join("lang.ini");
    let out_lang = Command::new(bin)
        .args(["/savelangfile", lang_file.to_str().unwrap()])
        .output()
        .expect("run /savelangfile");
    assert!(out_lang.status.success());
    let lang_txt = std::fs::read_to_string(&lang_file).unwrap();
    assert!(lang_txt.contains("TranslatorName="));
    assert!(lang_txt.contains("col_MACAddress="));

    let checks = [
        ("/scomma", "out.csv", "Host Name,IP Address"),
        ("/stab", "out.tsv", "Host Name\tIP Address"),
        ("/stext", "out.txt", "Description"),
        ("/stabular", "out.tab.txt", "LoopbackTcp"),
        ("/shtml", "out.html", "<table>"),
        ("/sverhtml", "out_ver.html", "Vertical Report"),
        ("/sxml", "out.xml", "<Description>LoopbackTcp</Description>"),
        ("/sjson", "out.json", "\"LoopbackTcp\""),
    ];

    for (flag, filename, expected_substr) in checks {
        let out_file = dir.0.join(filename);
        let output = Command::new(bin)
            .args([
                "/loadfile",
                hosts_file.to_str().unwrap(),
                "/IPHostDescFormat",
                "1",
                "/PingTimeout",
                "400",
                flag,
                out_file.to_str().unwrap(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("failed running {flag}: {e}"));
        assert!(output.status.success(), "{flag} exited with failure");
        let content = std::fs::read_to_string(&out_file).unwrap();
        assert!(
            content.contains(expected_substr),
            "{flag} output missing `{expected_substr}`:\n{content}"
        );
    }

    // Missing /loadfile must fail cleanly in headless CLI mode rather than exporting stale defaults.
    let bad_load = Command::new(bin)
        .args([
            "/loadfile",
            dir.0.join("does_not_exist.txt").to_str().unwrap(),
            "/sjson",
            dir.0.join("should_not_exist.json").to_str().unwrap(),
        ])
        .output()
        .expect("run /loadfile error check");
    assert!(!bad_load.status.success());

    server_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = server_thread.join();
}

#[test]
fn binary_cli_version_udp_probe_jitter_stddev_and_stop_after() {
    let bin = env!("CARGO_BIN_EXE_rtt");
    let dir = TempDirGuard::new("rtt_e2e_udp_test");

    let ver = Command::new(bin)
        .arg("--version")
        .output()
        .expect("run --version");
    assert!(ver.status.success());
    let ver_stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(ver_stdout.contains("RTT v"));
    assert!(ver_stdout.contains("GPL-3.0-only"));

    // Local UDP echo server answering both probe cycles cleanly.
    let udp_srv = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp server");
    let udp_port = udp_srv.local_addr().unwrap().port();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = std::sync::Arc::clone(&stop);
    let _ = udp_srv.set_read_timeout(Some(std::time::Duration::from_millis(25)));
    let udp_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((len, peer)) = udp_srv.recv_from(&mut buf) {
                let _ = udp_srv.send_to(&buf[..len], peer);
            }
        }
    });

    let hosts_file = dir.0.join("udp_hosts.txt");
    std::fs::write(
        &hosts_file,
        format!("udp://127.0.0.1:{udp_port}#text:rtt-echo LoopbackUdp\n"),
    )
    .unwrap();

    // Run 2 sweeps via `/StopAfter 2` with `/PingEverySeconds 1` and verify CSV columns + values.
    let csv_out = dir.0.join("udp_jitter.csv");
    let run = Command::new(bin)
        .args([
            "/loadfile",
            hosts_file.to_str().unwrap(),
            "/PingEverySeconds",
            "1",
            "--stop-after",
            "2",
            "/PingTimeout",
            "500",
            "/scomma",
            csv_out.to_str().unwrap(),
        ])
        .output()
        .expect("run headless udp sweep with --stop-after 2");
    assert!(run.status.success(), "--stop-after 2 failed");

    let csv = std::fs::read_to_string(&csv_out).unwrap();
    let header = csv.lines().next().unwrap_or("");
    assert!(header.contains("Jitter"), "missing Jitter header:\n{csv}");
    assert!(header.contains("Std Dev"), "missing Std Dev header:\n{csv}");
    assert!(csv.contains("LoopbackUdp"), "missing host row:\n{csv}");
    assert!(
        csv.contains("Responded ("),
        "expected UDP response status:\n{csv}"
    );

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = udp_thread.join();
}
