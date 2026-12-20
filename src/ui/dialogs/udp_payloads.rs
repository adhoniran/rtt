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

//! Modal editor for creating, cloning, validating, and previewing custom UDP payload profiles.

use crate::engine::udp::{
    UdpBuiltinPresetInfo, UdpTemplateCategory, UdpTemplateSpec, builtin_presets,
    silent_port_warning, template_library,
};
use crate::i18n::Strings;
use crate::model::{
    MAX_UDP_PAYLOAD_BYTES, UDP_IPV4_MTU_WARNING_BYTES, UdpPayloadEncoding, UdpPayloadProfile,
    decode_udp_payload, format_hex_ascii_preview, is_valid_udp_profile_name,
};
use crate::ui::theme::Palette;
use egui::{Align, Layout, RichText, ScrollArea, TextEdit};

/// Interactive state for the `Manage UDP Payloads` modal window.
#[derive(Debug, Clone)]
pub struct UdpPayloadsDialogState {
    /// Whether the modal window is currently open.
    pub open: bool,
    draft_profiles: Vec<UdpPayloadProfile>,
    selected_idx: Option<usize>,
    search_query: String,
    editor_name: String,
    editor_port: String,
    editor_encoding: UdpPayloadEncoding,
    editor_raw_data: String,
    editor_min_pad: String,
    editor_desc: String,
    editor_notes: Option<String>,
    dirty_notice: Option<String>,
}

/// Actions emitted by [`render_udp_payloads_dialog`] back to the main application state.
#[derive(Debug, Default)]
pub struct UdpPayloadsDialogResult {
    /// Updated full list of custom `[UdpPayloads]` profiles when saved.
    pub committed_profiles: Option<Vec<UdpPayloadProfile>>,
    /// Optional generated target snippet (`udp://127.0.0.1:<port>@<profile>`) to append to Hosts.
    pub insert_host_line: Option<String>,
}

impl UdpPayloadsDialogState {
    /// Constructs a closed placeholder state.
    #[must_use]
    pub fn closed() -> Self {
        Self {
            open: false,
            draft_profiles: Vec::new(),
            selected_idx: None,
            search_query: String::new(),
            editor_name: String::new(),
            editor_port: String::new(),
            editor_encoding: UdpPayloadEncoding::Text,
            editor_raw_data: String::new(),
            editor_min_pad: String::new(),
            editor_desc: String::new(),
            editor_notes: None,
            dirty_notice: None,
        }
    }

    /// Populates draft state from `profiles` and opens the modal.
    pub fn open_with(&mut self, profiles: &[UdpPayloadProfile]) {
        self.draft_profiles = profiles.to_vec();
        self.search_query.clear();
        self.dirty_notice = None;
        if self.draft_profiles.is_empty() {
            self.clear_editor();
        } else {
            self.load_profile_into_editor(0);
        }
        self.open = true;
    }

    fn clear_editor(&mut self) {
        self.selected_idx = None;
        self.editor_name = self.unique_suggested_name("custom_udp");
        self.editor_port.clear();
        self.editor_encoding = UdpPayloadEncoding::Text;
        self.editor_raw_data = r"PING\n".to_string();
        self.editor_min_pad.clear();
        self.editor_desc.clear();
        self.editor_notes = None;
    }

    fn load_profile_into_editor(&mut self, idx: usize) {
        let Some(p) = self.draft_profiles.get(idx).cloned() else {
            self.clear_editor();
            return;
        };
        self.selected_idx = Some(idx);
        self.editor_name = p.name;
        self.editor_port = p.port.map_or_else(String::new, |port| port.to_string());
        self.editor_encoding = p.encoding;
        self.editor_raw_data = p.raw_data;
        self.editor_min_pad = p.min_pad_bytes.map_or_else(String::new, |n| n.to_string());
        self.editor_desc = p.description;
        self.editor_notes = None;
        self.dirty_notice = None;
    }

    fn apply_template(&mut self, tpl: &UdpTemplateSpec) {
        self.selected_idx = None;
        self.editor_name = self.unique_suggested_name(tpl.id);
        self.editor_port = tpl.default_port.to_string();
        self.editor_encoding = tpl.encoding;
        self.editor_raw_data = tpl.raw_data.to_string();
        self.editor_min_pad = tpl
            .min_pad_bytes
            .map_or_else(String::new, |n| n.to_string());
        self.editor_desc = tpl.title.to_string();
        self.editor_notes = Some(tpl.notes.to_string());
        self.dirty_notice = Some("Template loaded into editor; click Save Profile to keep.".into());
    }

    fn apply_builtin_clone(&mut self, preset: &UdpBuiltinPresetInfo) {
        self.selected_idx = None;
        self.editor_name = self.unique_suggested_name(&format!("{}_custom", preset.id));
        self.editor_port = preset.port.to_string();
        self.editor_encoding = preset.encoding;
        self.editor_raw_data = preset.raw_data.to_string();
        self.editor_min_pad = preset
            .min_pad_bytes
            .map_or_else(String::new, |n| n.to_string());
        self.editor_desc = preset.title.to_string();
        self.editor_notes = Some(preset.description.to_string());
        self.dirty_notice = Some(
            "Built-in preset cloned to editor; save to override this port or reference via @name."
                .into(),
        );
    }

    fn unique_suggested_name(&self, base: &str) -> String {
        let clean: String = base
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let prefix = if clean.is_empty() { "profile" } else { &clean };
        if !self
            .draft_profiles
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(prefix))
        {
            return prefix.to_string();
        }
        for n in 2..=999 {
            let candidate = format!("{prefix}_{n}");
            if !self
                .draft_profiles
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case(&candidate))
            {
                return candidate;
            }
        }
        format!("{prefix}_new")
    }

    fn parse_editor_port(&self) -> Result<Option<u16>, String> {
        let t = self.editor_port.trim();
        if t.is_empty() || t == "0" {
            return Ok(None);
        }
        t.parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .map(Some)
            .ok_or_else(|| "Port must be 1..=65535 (or blank for @name-only)".to_string())
    }

    fn parse_editor_pad(&self) -> Result<Option<u16>, String> {
        let t = self.editor_min_pad.trim();
        if t.is_empty() || t == "0" {
            return Ok(None);
        }
        t.parse::<u16>()
            .ok()
            .filter(|&n| usize::from(n) <= MAX_UDP_PAYLOAD_BYTES)
            .map(Some)
            .ok_or_else(|| format!("Min Pad Bytes must be 0..={MAX_UDP_PAYLOAD_BYTES}"))
    }

    fn validate_editor(&self) -> Result<(UdpPayloadProfile, Vec<u8>), String> {
        let name = self.editor_name.trim().to_string();
        if !is_valid_udp_profile_name(&name) {
            return Err("Profile Name must be 1-64 characters matching [a-z0-9_-]+".to_string());
        }
        let conflict = self
            .draft_profiles
            .iter()
            .enumerate()
            .any(|(i, p)| Some(i) != self.selected_idx && p.name.eq_ignore_ascii_case(&name));
        if conflict {
            return Err(format!("Profile name '@{name}' already exists"));
        }

        let port = self.parse_editor_port()?;
        let min_pad_bytes = self.parse_editor_pad()?;
        let bytes = decode_udp_payload(self.editor_encoding, &self.editor_raw_data, min_pad_bytes)?;
        let profile = UdpPayloadProfile {
            name,
            port,
            encoding: self.editor_encoding,
            raw_data: self.editor_raw_data.clone(),
            min_pad_bytes,
            description: self.editor_desc.trim().to_string(),
        };
        Ok((profile, bytes))
    }

    fn commit_editor_to_list(&mut self) -> Result<UdpPayloadProfile, String> {
        let (profile, _) = self.validate_editor()?;
        match self.selected_idx {
            Some(idx) if idx < self.draft_profiles.len() => {
                self.draft_profiles[idx] = profile.clone();
            }
            _ => {
                self.draft_profiles.push(profile.clone());
                self.selected_idx = Some(self.draft_profiles.len() - 1);
            }
        }
        self.dirty_notice = Some(format!("Saved profile '@{}'", profile.name));
        Ok(profile)
    }
}

/// Renders the `Manage UDP Payloads` modal window and returns any saved changes or host snippet.
pub fn render_udp_payloads_dialog(
    ctx: &egui::Context,
    state: &mut UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
) -> UdpPayloadsDialogResult {
    if !state.open {
        return UdpPayloadsDialogResult::default();
    }

    let mut open = state.open;
    let mut result = UdpPayloadsDialogResult::default();

    egui::Window::new(strings.get("dlg_udp_payloads_title", "Manage UDP Payloads"))
        .open(&mut open)
        .default_size([860.0, 560.0])
        .resizable(true)
        .collapsible(false)
        .show(ctx, |ui| {
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(280.0, 490.0),
                    Layout::top_down(Align::Min),
                    |ui| render_left_catalog(ui, state, strings, pal),
                );
                ui.separator();
                ui.vertical(|ui| {
                    render_right_editor(ui, state, strings, pal, &mut result);
                });
            });
        });

    if !open {
        state.open = false;
    }
    result
}

enum CatalogPendingAction {
    None,
    Load(usize),
    Duplicate(usize),
    Delete(usize),
    CloneBuiltin(&'static UdpBuiltinPresetInfo),
}

fn render_left_catalog(
    ui: &mut egui::Ui,
    state: &mut UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
) {
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut state.search_query)
                .desired_width(190.0)
                .hint_text(strings.get("udp_search_hint", "Filter profiles or ports...")),
        );
        if ui.button(strings.get("btn_new", "+ New")).clicked() {
            state.clear_editor();
        }
    });
    ui.add_space(4.0);

    let q = state.search_query.trim().to_ascii_lowercase();
    let mut pending = CatalogPendingAction::None;

    ScrollArea::vertical()
        .id_salt("udp_catalog_scroll")
        .max_height(455.0)
        .show(ui, |ui| {
            render_custom_profiles_list(ui, state, &q, strings, pal, &mut pending);
            ui.separator();
            render_builtin_presets_list(ui, &q, strings, pal, &mut pending);
        });

    apply_catalog_pending_action(state, pending);
}

fn render_custom_profiles_list(
    ui: &mut egui::Ui,
    state: &UdpPayloadsDialogState,
    q: &str,
    strings: &Strings,
    pal: &Palette,
    pending: &mut CatalogPendingAction,
) {
    ui.label(
        RichText::new(strings.get("udp_custom_heading", "Custom Profiles"))
            .strong()
            .color(pal.accent),
    );
    if state.draft_profiles.is_empty() {
        ui.label(
            RichText::new(strings.get("udp_none_saved", "No custom profiles yet."))
                .small()
                .color(pal.text_muted),
        );
    }
    for (idx, prof) in state.draft_profiles.iter().enumerate() {
        let matches = q.is_empty()
            || prof.name.to_ascii_lowercase().contains(q)
            || prof.description.to_ascii_lowercase().contains(q)
            || prof.port.is_some_and(|p| p.to_string().contains(q));
        if !matches {
            continue;
        }
        let port_lbl = prof
            .port
            .map_or_else(|| "@only".to_string(), |p| format!(":{p}"));
        let byte_lbl = decode_udp_payload(prof.encoding, &prof.raw_data, prof.min_pad_bytes)
            .map_or_else(|_| "err".to_string(), |b| format!("{}B", b.len()));
        ui.horizontal(|ui| {
            if ui
                .selectable_label(
                    state.selected_idx == Some(idx),
                    format!("@{} ({port_lbl}, {byte_lbl})", prof.name),
                )
                .clicked()
            {
                *pending = CatalogPendingAction::Load(idx);
            }
            if ui.small_button("Dup").clicked() {
                *pending = CatalogPendingAction::Duplicate(idx);
            }
            if ui
                .small_button(RichText::new("Del").color(pal.fail))
                .clicked()
            {
                *pending = CatalogPendingAction::Delete(idx);
            }
        });
    }
}

fn render_builtin_presets_list(
    ui: &mut egui::Ui,
    q: &str,
    strings: &Strings,
    pal: &Palette,
    pending: &mut CatalogPendingAction,
) {
    ui.label(
        RichText::new(strings.get(
            "udp_builtins_heading",
            "Built-in Safe Presets (Auto-matched)",
        ))
        .strong()
        .color(pal.ok),
    );
    for preset in builtin_presets() {
        let matches = q.is_empty()
            || preset.title.to_ascii_lowercase().contains(q)
            || preset.id.contains(q)
            || preset.port.to_string().contains(q);
        if !matches {
            continue;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!(":{} {}", preset.port, preset.title)).small());
            if ui.small_button("Clone").clicked() {
                *pending = CatalogPendingAction::CloneBuiltin(preset);
            }
        });
    }
}

fn apply_catalog_pending_action(state: &mut UdpPayloadsDialogState, pending: CatalogPendingAction) {
    match pending {
        CatalogPendingAction::None => {}
        CatalogPendingAction::Load(idx) => state.load_profile_into_editor(idx),
        CatalogPendingAction::Duplicate(idx) => {
            if let Some(mut copy) = state.draft_profiles.get(idx).cloned() {
                copy.name = state.unique_suggested_name(&format!("{}_copy", copy.name));
                copy.port = None;
                state.draft_profiles.push(copy);
                state.load_profile_into_editor(state.draft_profiles.len() - 1);
            }
        }
        CatalogPendingAction::Delete(idx) => {
            if idx < state.draft_profiles.len() {
                state.draft_profiles.remove(idx);
                if state.draft_profiles.is_empty() {
                    state.clear_editor();
                } else {
                    state.load_profile_into_editor(idx.min(state.draft_profiles.len() - 1));
                }
            }
        }
        CatalogPendingAction::CloneBuiltin(preset) => state.apply_builtin_clone(preset),
    }
}

fn render_right_editor(
    ui: &mut egui::Ui,
    state: &mut UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
    result: &mut UdpPayloadsDialogResult,
) {
    ScrollArea::vertical()
        .id_salt("udp_editor_scroll")
        .max_height(445.0)
        .show(ui, |ui| {
            render_editor_form_fields(ui, state, strings, pal);
            ui.add_space(6.0);
            render_template_bar(ui, state, strings);
            ui.add_space(4.0);
            ui.label(strings.get("udp_payload_data", "Payload Data:"));
            ui.add_sized(
                [ui.available_width(), 92.0],
                TextEdit::multiline(&mut state.editor_raw_data)
                    .code_editor()
                    .desired_rows(4),
            );
            render_live_preview_and_status(ui, state, strings, pal);
        });

    ui.separator();
    render_editor_footer(ui, state, strings, pal, result);
}

fn render_editor_form_fields(
    ui: &mut egui::Ui,
    state: &mut UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
) {
    egui::Grid::new("udp_editor_grid")
        .num_columns(2)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            ui.label(strings.get("udp_profile_name", "Profile Name ([a-z0-9_-]+):"));
            ui.add(TextEdit::singleline(&mut state.editor_name).code_editor());
            ui.end_row();

            ui.label(strings.get("udp_auto_port", "Auto-match UDP Port (optional):"));
            ui.add(
                TextEdit::singleline(&mut state.editor_port)
                    .desired_width(110.0)
                    .hint_text("e.g. 5060"),
            );
            ui.end_row();

            ui.label(strings.get("udp_description", "Description:"));
            ui.text_edit_singleline(&mut state.editor_desc);
            ui.end_row();

            ui.label(strings.get("udp_encoding", "Encoding:"));
            ui.horizontal(|ui| {
                ui.radio_value(
                    &mut state.editor_encoding,
                    UdpPayloadEncoding::Text,
                    strings.get("udp_enc_text", "Text (UTF-8 + \\r\\n\\t\\xNN)"),
                );
                ui.radio_value(
                    &mut state.editor_encoding,
                    UdpPayloadEncoding::Hex,
                    strings.get("udp_enc_hex", "Hex (bytes)"),
                );
            });
            ui.end_row();

            ui.label(strings.get("udp_min_pad", "Min Pad Bytes (optional):"));
            ui.add(
                TextEdit::singleline(&mut state.editor_min_pad)
                    .desired_width(110.0)
                    .hint_text("0 or 1200 (QUIC)"),
            );
            ui.end_row();
        });

    if let Ok(Some(port)) = state.parse_editor_port()
        && let Some(warning) = silent_port_warning(port)
    {
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(pal.warn_bg)
            .stroke(egui::Stroke::new(1.0, pal.warn))
            .inner_margin(egui::Margin::same(6))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(format!(
                        "{}: {warning}",
                        strings.get("udp_warn_silent_port", "Silent / Unidirectional UDP Port")
                    ))
                    .small()
                    .color(pal.warn),
                );
            });
    }

    if let Some(notes) = &state.editor_notes {
        ui.label(
            RichText::new(format!("Note: {notes}"))
                .small()
                .color(pal.text_muted),
        );
    }
    if let Some(notice) = &state.dirty_notice {
        ui.label(RichText::new(notice).small().color(pal.accent));
    }
}

fn render_template_bar(ui: &mut egui::Ui, state: &mut UdpPayloadsDialogState, strings: &Strings) {
    ui.horizontal(|ui| {
        ui.menu_button(
            strings.get("udp_insert_template", "Insert Template ▾"),
            |ui| {
                for cat in UdpTemplateCategory::all() {
                    ui.menu_button(cat.label(), |ui| {
                        for tpl in template_library().iter().filter(|t| t.category == cat) {
                            let label = format!("{} (UDP/{})", tpl.title, tpl.default_port);
                            if ui.button(label).clicked() {
                                state.apply_template(tpl);
                                ui.close();
                            }
                        }
                    });
                }
            },
        );
    });
}

fn render_live_preview_and_status(
    ui: &mut egui::Ui,
    state: &UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
) {
    ui.add_space(4.0);
    match state.validate_editor() {
        Ok((_, bytes)) => {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Effective size: {} bytes", bytes.len()))
                        .small()
                        .color(pal.ok),
                );
                if bytes.len() > UDP_IPV4_MTU_WARNING_BYTES {
                    ui.label(
                        RichText::new(format!(
                            "⚠ Exceeds {UDP_IPV4_MTU_WARNING_BYTES}B Ethernet MTU (may fragment)"
                        ))
                        .small()
                        .color(pal.warn),
                    );
                }
            });
            let preview = format_hex_ascii_preview(&bytes, 128);
            ui.label(
                RichText::new(preview)
                    .monospace()
                    .small()
                    .color(pal.text_muted),
            );
        }
        Err(err) => {
            ui.label(
                RichText::new(format!(
                    "{}: {err}",
                    strings.get("udp_err_invalid_hex", "Invalid UDP payload definition")
                ))
                .small()
                .color(pal.fail),
            );
        }
    }
}

fn render_editor_footer(
    ui: &mut egui::Ui,
    state: &mut UdpPayloadsDialogState,
    strings: &Strings,
    pal: &Palette,
    result: &mut UdpPayloadsDialogResult,
) {
    let valid = state.validate_editor().is_ok();
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if ui.button(strings.get("btn_cancel", "Cancel")).clicked() {
            state.open = false;
        }
        if ui
            .add_enabled(
                valid,
                egui::Button::new(
                    RichText::new(strings.get("btn_save_close", "Save & Close"))
                        .strong()
                        .color(pal.ok),
                ),
            )
            .clicked()
            && state.commit_editor_to_list().is_ok()
        {
            result.committed_profiles = Some(state.draft_profiles.clone());
            state.open = false;
        }
        if ui
            .add_enabled(
                valid,
                egui::Button::new(strings.get("udp_save_profile", "Save Profile")),
            )
            .clicked()
        {
            let _ = state.commit_editor_to_list();
        }
        if ui
            .add_enabled(
                valid,
                egui::Button::new(strings.get("udp_insert_hosts", "Insert in Hosts List")),
            )
            .clicked()
            && let Ok(profile) = state.commit_editor_to_list()
        {
            let port = profile.port.unwrap_or(5000);
            let line = if profile.description.is_empty() {
                format!("udp://127.0.0.1:{port}@{}", profile.name)
            } else {
                format!(
                    "udp://127.0.0.1:{port}@{} {}",
                    profile.name, profile.description
                )
            };
            result.committed_profiles = Some(state.draft_profiles.clone());
            result.insert_host_line = Some(line);
        }
    });
}
