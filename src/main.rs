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

//! Executable entry point for CLI exports and the native RTT desktop GUI.

#![deny(unsafe_op_in_unsafe_fn)]

use rtt::cli::{CliAction, parse_cli_args, print_help, print_version};
use rtt::engine::{run_timed_sweep, spawn_engine_with_stop_after};
use rtt::export::write_export_file;
use rtt::i18n::Strings;
use rtt::ui::{RttApp, UiLaunchOptions, disarm_external_exec_alerts};

fn main() -> anyhow::Result<()> {
    rtt::telemetry::init_tracing();

    let args: Vec<String> = std::env::args().collect();
    let cli = parse_cli_args(&args);

    if cli.show_help {
        print_help();
        return Ok(());
    }
    if cli.show_version {
        print_version();
        return Ok(());
    }
    if let Some(err) = cli.cli_error {
        return Err(anyhow::anyhow!("{err}"));
    }

    let strings = Strings::load_default_adjacent();

    if let Some(lang_path) = cli.save_lang_file {
        strings.save_template(&lang_path)?;
        println!("Language template saved to {}", lang_path.display());
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    if cli.headless_export.is_some() {
        return run_headless_mode(&rt, cli);
    }

    run_gui_mode(&rt, cli, strings)
}

fn run_headless_mode(rt: &tokio::runtime::Runtime, cli: CliAction) -> anyhow::Result<()> {
    if let Some(err) = cli.load_file_error {
        return Err(anyhow::anyhow!("{err}"));
    }
    let Some((format, out_path)) = cli.headless_export else {
        return Ok(());
    };
    rt.block_on(async {
        let hosts =
            run_timed_sweep(&cli.config, cli.stop_after_duration, cli.stop_after_cycles).await;
        write_export_file(
            &out_path,
            &hosts,
            &cli.config.view.visible_columns,
            format,
            cli.config.view.high_resolution_ping_time,
            cli.config.advanced.add_header_line_csv_tab,
        )
        .await
    })?;
    Ok(())
}

fn run_gui_mode(
    rt: &tokio::runtime::Runtime,
    cli: CliAction,
    strings: Strings,
) -> anyhow::Result<()> {
    let mut cfg_for_ui = cli.config;
    let pending_external_exec =
        disarm_external_exec_alerts(&mut cfg_for_ui, cli.external_config_used);
    let start_running = cfg_for_ui.ping.start_immediately;
    let _rt_guard = rt.enter();
    let engine =
        spawn_engine_with_stop_after(cfg_for_ui.clone(), start_running, cli.stop_after_duration);
    let title = cfg_for_ui.ping.window_title.clone();
    let cfg_path = cli.config_path;
    let external_config_label = cli
        .external_config_used
        .then(|| cfg_path.display().to_string());
    let mut notices = Vec::new();
    if let Some(err) = cli.load_file_error {
        notices.push(err);
    }
    notices.extend(cfg_for_ui.config_warnings.iter().cloned());
    let launch_opts = UiLaunchOptions {
        pending_external_exec,
        external_config_label,
        startup_notice: (!notices.is_empty()).then(|| notices.join("\n")),
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(cfg_for_ui.session.window_size)
        .with_min_inner_size([820.0, 480.0]);
    if let Some(pos) = cfg_for_ui.session.window_pos {
        viewport = viewport.with_position(pos);
    }
    if cfg_for_ui.session.window_maximized {
        viewport = viewport.with_maximized(true);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "RTT",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(RttApp::new(
                cc,
                cfg_for_ui,
                cfg_path,
                strings,
                engine,
                launch_opts,
            )))
        }),
    )
    .map_err(|e| anyhow::anyhow!("GUI error: {e}"))?;

    Ok(())
}
