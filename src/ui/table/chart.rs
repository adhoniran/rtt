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

//! Interactive real-time latency plot and hover tooltip formatting for the lower panel.

use crate::i18n::Strings;
use crate::model::{HostHistory, HostState, PlotSample, format_rtt_us};
use crate::ui::theme::Palette;
use chrono::{DateTime, Local};
use egui::Color32;
use egui_plot::{HLine, HoverPosition, Legend, Line, LineStyle, Plot, PlotPoints, Points};

pub(super) fn render_lower_latency_chart(
    body_ui: &mut egui::Ui,
    host: &HostState,
    history: &HostHistory,
    high_res: bool,
    strings: &Strings,
    pal: &Palette,
) {
    let samples: Vec<PlotSample> = history.plot_samples.iter().copied().collect();
    let mut ok_pts = Vec::new();
    let mut ok_indices = Vec::new();
    let mut fail_pts = Vec::new();
    let mut fail_indices = Vec::new();

    for (idx, sample) in samples.iter().enumerate() {
        if sample.succeeded {
            ok_pts.push([idx as f64, sample.rtt_ms]);
            ok_indices.push(idx);
        } else {
            fail_pts.push([idx as f64, 0.0]);
            fail_indices.push(idx);
        }
    }

    let mean_ms = host.average_ping_time_us().map(|us| us / 1000.0);
    let stddev_ms = host.stddev_ping_time_us().map(|us| us / 1000.0);
    let lat_lbl = strings.get("plot_latency_ms", "Latency (ms)");
    let fail_lbl = strings.get("plot_failures", "Failures").to_string();
    let fail_lbl_for_fmt = fail_lbl.clone();
    let mean_lbl = strings.get("plot_mean_avg", "Mean (Avg)");
    let upper_sd_lbl = strings.get("plot_mean_plus_sd", "Mean + StdDev");
    let lower_sd_lbl = strings.get("plot_mean_minus_sd", "Mean - StdDev");

    Plot::new("latency_plot")
        .height(body_ui.available_height().max(24.0))
        .show_axes([true, true])
        .include_y(0.0)
        .legend(Legend::default())
        .label_formatter(move |pos| {
            format_chart_hover_label(
                pos,
                &samples,
                &ok_indices,
                &fail_indices,
                &fail_lbl_for_fmt,
                high_res,
            )
        })
        .show(body_ui, |plot_ui| {
            plot_ui.line(
                Line::new(lat_lbl, PlotPoints::from(ok_pts.clone()))
                    .color(pal.accent)
                    .width(2.0)
                    .allow_hover(true),
            );
            if !ok_pts.is_empty() {
                plot_ui.points(
                    Points::new(lat_lbl, PlotPoints::from(ok_pts))
                        .id("latency_points")
                        .color(pal.accent)
                        .radius(3.4)
                        .highlight(true),
                );
            }
            if let Some(mean) = mean_ms {
                plot_ui.hline(
                    HLine::new(mean_lbl, mean)
                        .color(pal.ok)
                        .width(1.2)
                        .style(LineStyle::dotted_dense()),
                );
                if let Some(sd) = stddev_ms
                    && sd > 0.0
                {
                    let band_color = pal.warn.gamma_multiply(0.8);
                    plot_ui.hline(
                        HLine::new(upper_sd_lbl, mean + sd)
                            .color(band_color)
                            .width(1.1)
                            .style(LineStyle::dashed_dense()),
                    );
                    let lower = (mean - sd).max(0.0);
                    plot_ui.hline(
                        HLine::new(lower_sd_lbl, lower)
                            .color(band_color)
                            .width(1.1)
                            .style(LineStyle::dashed_dense()),
                    );
                }
            }
            if !fail_pts.is_empty() {
                plot_ui.points(
                    Points::new(fail_lbl, PlotPoints::from(fail_pts))
                        .color(Color32::from_rgb(239, 68, 68))
                        .radius(4.5)
                        .highlight(true),
                );
            }
        });
}

fn format_chart_hover_label(
    pos: &HoverPosition<'_>,
    samples: &[PlotSample],
    ok_indices: &[usize],
    fail_indices: &[usize],
    fail_label: &str,
    high_res: bool,
) -> Option<String> {
    let HoverPosition::NearDataPoint {
        plot_name, index, ..
    } = pos
    else {
        return None;
    };
    let sample_idx = if *plot_name == fail_label {
        fail_indices.get(*index).copied()
    } else {
        ok_indices.get(*index).copied()
    }?;
    let sample = samples.get(sample_idx)?;
    let ms_epoch = (sample.epoch_secs * 1000.0).round() as i64;
    let time_str = DateTime::from_timestamp_millis(ms_epoch)
        .map_or_default(|dt| dt.with_timezone(&Local).format("%H:%M:%S%.3f").to_string());

    if sample.succeeded {
        let rtt_str = format_rtt_us(sample.rtt_ms * 1000.0, high_res);
        Some(format!(
            "Sample #{} ({time_str})\nResponse time: {rtt_str}",
            sample_idx + 1
        ))
    } else {
        Some(format!(
            "Sample #{} ({time_str})\nStatus: Failed / Timed out",
            sample_idx + 1
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_plot::PlotPoint;

    #[test]
    fn chart_hover_formats_response_time_for_ok_and_fail_samples() {
        let samples = vec![
            PlotSample {
                epoch_secs: 1_700_000_000.125,
                rtt_ms: 14.325,
                succeeded: true,
            },
            PlotSample {
                epoch_secs: 1_700_000_005.000,
                rtt_ms: 0.0,
                succeeded: false,
            },
        ];
        let ok_indices = [0];
        let fail_indices = [1];

        let ok_label = format_chart_hover_label(
            &HoverPosition::NearDataPoint {
                plot_name: "Latency (ms)",
                position: PlotPoint::new(0.0, 14.325),
                index: 0,
            },
            &samples,
            &ok_indices,
            &fail_indices,
            "Failures",
            true,
        )
        .expect("hover label for ok point");
        assert!(ok_label.contains("Sample #1 ("));
        assert!(ok_label.contains("Response time: 14.325 ms"));

        let fail_label = format_chart_hover_label(
            &HoverPosition::NearDataPoint {
                plot_name: "Failures",
                position: PlotPoint::new(1.0, 0.0),
                index: 0,
            },
            &samples,
            &ok_indices,
            &fail_indices,
            "Failures",
            true,
        )
        .expect("hover label for failure point");
        assert!(fail_label.contains("Sample #2 ("));
        assert!(fail_label.contains("Failed / Timed out"));
    }
}
