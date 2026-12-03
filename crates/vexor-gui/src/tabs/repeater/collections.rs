use std::collections::BTreeMap;

use egui::{RichText, ScrollArea, TextEdit, Ui};
use vexor_core::repeater::{RepeaterTab, DEFAULT_COLLECTION};

use crate::{app::VexorApp, theme::TEXT_MUTED};
use super::{hide_repeater_tab, reopen_repeater_tab, RepeaterTabState};

#[derive(Default)]
pub(super) struct Editor {
    original: Option<String>,
    name: String,
}

pub(super) enum Action {
    Create(String),
    Rename(String, String),
    Delete(String),
    Collapse(String, bool),
    NewTab(String),
    Select(String),
    Open(String),
    Close(String),
    Move(String, String),
}

impl Action {
    // Apply after drawing the editor, so a field losing focus can save its draft first.
    pub(super) fn apply(self, app: &mut VexorApp) {
        let editing = matches!(self, Self::Create(_) | Self::Rename(_, _));
        let result = match self {
            Self::Create(name) => app.engine.repeater_create_collection(&name),
            Self::Rename(old, name) => app.engine.repeater_rename_collection(&old, &name),
            Self::Delete(name) => app.engine.repeater_delete_collection(&name),
            Self::Collapse(name, collapsed) => app.engine.repeater_set_collection_collapsed(&name, collapsed),
            Self::Move(id, name) => app.engine.repeater_move_tab(&id, &name),
            Self::NewTab(name) => {
                let tab = app.engine.repeater_new_tab_in_collection(None, name);
                app.repeater_state.sync_from_engine(&app.engine);
                app.repeater_state.select(&tab.id);
                return;
            }
            Self::Select(id) => return app.repeater_state.select(&id),
            Self::Open(id) => return reopen_repeater_tab(app, id),
            Self::Close(id) => return hide_repeater_tab(app, id),
        };
        match result {
            Ok(()) => {
                if editing {
                    app.repeater_state.collection_editor = None;
                }
                app.repeater_state.sync_from_engine(&app.engine);
            }
            Err(error) => app.notify(error.to_string()),
        }
    }
}

pub(super) fn sidebar(state: &mut RepeaterTabState, ui: &mut Ui) -> Option<Action> {
    let mut action = None;
    ui.horizontal(|ui| {
        ui.label(RichText::new("COLLECTIONS").small().strong().color(TEXT_MUTED));
        let open = state.tabs.iter().filter(|tab| tab.open).count();
        ui.label(RichText::new(format!("{open}/{} open", state.tabs.len())).small().color(TEXT_MUTED));
    });
    ui.horizontal(|ui| {
        if ui.small_button("+ Collection").clicked() {
            state.collection_editor = Some(Editor::default());
        }
        if ui.small_button("+ Tab").on_hover_text("Add a tab to the current collection").clicked() {
            action = Some(Action::NewTab(state.active_collection()));
        }
    });
    if let Some(edit) = &mut state.collection_editor {
        let field = ui.add(TextEdit::singleline(&mut edit.name).desired_width(f32::INFINITY).hint_text("Collection name"));
        let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let mut cancel = false;
        ui.horizontal(|ui| {
            let label = if edit.original.is_some() { "Rename" } else { "Create" };
            let valid = !edit.name.trim().is_empty() && edit.original.as_deref() != Some(edit.name.trim());
            if valid && enter || ui.add_enabled(valid, egui::Button::new(label).small()).clicked() {
                let name = edit.name.trim().to_owned();
                action = Some(match &edit.original {
                    Some(old) => Action::Rename(old.clone(), name),
                    None => Action::Create(name),
                });
            }
            cancel = ui.small_button("Cancel").clicked();
        });
        if cancel {
            state.collection_editor = None;
        }
    }
    ui.horizontal(|ui| {
        let clear_width = if state.tab_filter.is_empty() { 0.0 } else { 24.0 };
        ui.add_sized([(ui.available_width() - clear_width).max(60.0), 22.0],
            TextEdit::singleline(&mut state.tab_filter).hint_text("Filter collections or tabs…"));
        if !state.tab_filter.is_empty() && ui.small_button("×").on_hover_text("Clear filter").clicked() {
            state.tab_filter.clear();
        }
    });
    ui.separator();

    let filter = state.tab_filter.trim().to_lowercase();
    let mut members: BTreeMap<&str, Vec<&RepeaterTab>> = BTreeMap::new();
    for tab in &state.tabs {
        members.entry(tab.collection.as_str()).or_default().push(tab);
    }
    ScrollArea::vertical().id_salt("repeater_collection_scroll").auto_shrink([false, false]).show(ui, |ui| {
        let mut any = false;
        for group in &state.collections {
            let tabs = members.get(group.name.as_str()).map(Vec::as_slice).unwrap_or_default();
            let group_matches = filter.is_empty() || group.name.to_lowercase().contains(&filter);
            let mut visible = tabs.iter().copied().filter(|t| group_matches || t.name.to_lowercase().contains(&filter)).peekable();
            if !group_matches && visible.peek().is_none() { continue; }
            any = true;
            let collapsed = group.collapsed && filter.is_empty();
            ui.push_id(&group.name, |ui| {
                ui.horizontal(|ui| {
                    let label = format!("{} {}  ({})", if collapsed { "▸" } else { "▾" }, group.name, tabs.len());
                    let header = ui.add_sized([(ui.available_width() - 25.0).max(60.0), 22.0],
                        egui::Button::new(RichText::new(label).strong()).truncate().frame(false));
                    if header.clicked() && filter.is_empty() {
                        action = Some(Action::Collapse(group.name.clone(), !group.collapsed));
                    }
                    header.on_hover_text("Click to collapse or expand; right-click for collection actions").context_menu(|ui| {
                        if ui.button("New tab in collection").clicked() {
                            action = Some(Action::NewTab(group.name.clone()));
                            ui.close_menu();
                        }
                        if group.name != DEFAULT_COLLECTION {
                            if ui.button("Rename collection…").clicked() {
                                state.collection_editor = Some(Editor { original: Some(group.name.clone()), name: group.name.clone() });
                                ui.close_menu();
                            }
                            if ui.button("Delete collection · move tabs to Default").clicked() {
                                action = Some(Action::Delete(group.name.clone()));
                                ui.close_menu();
                            }
                        }
                    });
                    if ui.small_button("+").on_hover_text(format!("Add a tab to {}", group.name)).clicked() {
                        action = Some(Action::NewTab(group.name.clone()));
                    }
                });
                if collapsed { return; }
                for tab in visible {
                    ui.push_id(&tab.id, |ui| ui.horizontal(|ui| {
                        let selected = state.selected_tab.as_deref() == Some(&tab.id);
                        let label = RichText::new(&tab.name).small();
                        let label = if tab.open { label } else { label.weak().italics() };
                        let width = (ui.available_width() - if tab.open { 24.0 } else { 0.0 }).max(60.0);
                        let row = ui.add_sized([width, 21.0], egui::Button::new(label).frame(false).selected(selected).truncate());
                        if row.clicked() {
                            action = Some(if tab.open { Action::Select(tab.id.clone()) } else { Action::Open(tab.id.clone()) });
                        }
                        row.on_hover_text(if tab.open { "Click to select; right-click to move" } else { "Saved tab · click to reopen" }).context_menu(|ui| {
                            if ui.button(if tab.open { "Close tab (keep saved)" } else { "Reopen tab" }).clicked() {
                                action = Some(if tab.open { Action::Close(tab.id.clone()) } else { Action::Open(tab.id.clone()) });
                                ui.close_menu();
                            }
                            ui.menu_button("Move to collection", |ui| {
                                for target in &state.collections {
                                    if ui.add_enabled(target.name != group.name, egui::Button::new(&target.name)).clicked() {
                                        action = Some(Action::Move(tab.id.clone(), target.name.clone()));
                                        ui.close_menu();
                                    }
                                }
                            });
                        });
                        if tab.open && ui.small_button("×").on_hover_text("Close tab; keep it in this collection").clicked() {
                            action = Some(Action::Close(tab.id.clone()));
                        }
                    }));
                }
            });
        }
        if !any { ui.weak("No matching collections or tabs."); }
    });
    action
}
