//! Manager "Emergency access" section: the overview of grants, the grant detail with its actions,
//! and the invite, accept and take-over forms. Active while the sidebar's Emergency access entry
//! is selected; the item list, detail and edit stay untouched. The vault viewer is in
//! [`super::manager_emergency_vault`].

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use vk_vault::{
    VaultService,
    model::{EmergencyOverview, EmergencyReply, EmergencyRequest},
};
use zeroize::Zeroizing;

use super::{App, handler, manager_emergency_vault::Viewer};
use crate::{
    emergency_view::{
        self as view, ListRow, Role, RowKind, WAIT_CHOICES, access_from_index, access_index,
    },
    keymap::Command,
    sidebar::SidebarKey,
    ui::{EmergencyGrantView, EmergencyRow, EmergencyState, ManagerWindow},
    viewmodel,
};

const NO_EMPTY_STATE: i32 = 4;

/// Replies belong to the pane that asked: leaving the pane or locking starts a new epoch, so a
/// late answer (and the vault it carries) is dropped instead of shown.
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    Nothing = 0,
    Grant = 1,
    Invite = 2,
    Takeover = 3,
    Vault = 4,
    Accept = 5,
}

impl View {
    const fn is_form(self) -> bool {
        matches!(self, Self::Invite | Self::Takeover | Self::Accept)
    }
}

pub(super) struct EmergencyPane {
    pub(super) epoch: u64,
    pub(super) overview: EmergencyOverview,
    rows: Vec<ListRow>,
    pub(super) selected: Option<Arc<str>>,
    pub(super) view: View,
    /// The contact's key phrase the user is asked to compare before confirming.
    fingerprint: Option<String>,
    /// The decrypted items of the open vault viewer; they live only as long as it is shown.
    pub(super) viewer: Option<Viewer>,
}

impl Default for EmergencyPane {
    fn default() -> Self {
        Self {
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            overview: EmergencyOverview::default(),
            rows: Vec::new(),
            selected: None,
            view: View::Nothing,
            fingerprint: None,
            viewer: None,
        }
    }
}

impl EmergencyPane {
    pub(super) fn strings(&self, window: &ManagerWindow) -> Vec<String> {
        let mut strings: Vec<String> = self
            .overview
            .trusted
            .iter()
            .chain(&self.overview.granted)
            .flat_map(|grant| [grant.name.clone(), grant.email.clone()])
            .collect();
        strings.extend(self.fingerprint.clone());
        if let Some(viewer) = &self.viewer {
            strings.extend(viewer.strings());
        }
        let state = window.global::<EmergencyState>();
        strings.extend([
            state.get_takeover_password().to_string(),
            state.get_takeover_repeat().to_string(),
        ]);
        strings
    }
}

fn to_i32(value: usize) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn labels(days: &[u32]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        days.iter()
            .map(|days| SharedString::from(view::days_label(*days)))
            .collect::<Vec<_>>(),
    ))
}

fn ui_row(row: &ListRow) -> EmergencyRow {
    EmergencyRow {
        kind: match row.kind {
            RowKind::Header => 0,
            RowKind::Grant => 1,
            RowKind::Note => 2,
        },
        name: row.name.as_str().into(),
        subtitle: row.subtitle.as_str().into(),
        badge: row
            .status
            .map_or_else(String::new, view::status_label)
            .into(),
        tone: row.status.map_or(0, view::badge_tone),
        accepts: row.accepts,
    }
}

fn clear_forms(state: &EmergencyState) {
    state.set_invite_email(SharedString::new());
    state.set_invite_access(0);
    state.set_invite_wait_index(default_wait_index());
    state.set_accept_link(SharedString::new());
    state.set_takeover_password(SharedString::new());
    state.set_takeover_repeat(SharedString::new());
}

fn default_wait_index() -> i32 {
    view::wait_index(&WAIT_CHOICES, view::DEFAULT_WAIT_DAYS).map_or(0, to_i32)
}

impl<S: VaultService> App<S> {
    pub(super) fn bind_manager_emergency(&self, window: &ManagerWindow) {
        let state = window.global::<EmergencyState>();
        state.on_refresh(handler!(self, |app| app.request_emergency_overview()));
        state.on_invite_open(handler!(self, |app| app.open_invite_form()));
        state.on_accept_open(handler!(self, |app| app.open_accept_form()));
        state.on_select(handler!(self, |app, row| app.select_grant_row(row)));
        state.on_reinvite(handler!(self, |app| app.reinvite_selected()));
        state.on_confirm_open(handler!(self, |app| app.request_fingerprint()));
        state.on_confirm_submit(handler!(self, |app| app.confirm_selected()));
        state.on_update_submit(handler!(self, |app| app.update_selected()));
        state.on_remove(handler!(self, |app| app.remove_selected()));
        state.on_approve(handler!(self, |app| app.approve_selected()));
        state.on_reject(handler!(self, |app| app.reject_selected()));
        state.on_initiate(handler!(self, |app| app.initiate_selected()));
        state.on_view_vault(handler!(self, |app| app.view_selected_vault()));
        state.on_takeover_open(handler!(self, |app| app.open_takeover_form()));
        state.on_invite_submit(handler!(self, |app| app.submit_invite()));
        state.on_accept_submit(handler!(self, |app| app.submit_accept()));
        state.on_takeover_submit(handler!(self, |app| app.submit_takeover()));
        state.on_back(handler!(self, |app| {
            app.emergency_back();
        }));
        state.on_item_select(handler!(self, |app, row| app.select_viewer_item(row)));
        state.on_item_reveal(handler!(self, |app, field| app.toggle_viewer_field(field)));
        state.on_item_copy(handler!(self, false, |app, field| app.copy_viewer_field(field)));
    }

    pub(super) fn in_emergency_mode(&self) -> bool {
        self.manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.sidebar_key == SidebarKey::Emergency)
    }

    pub(super) fn emergency_epoch(&self) -> Option<u64> {
        self.manager
            .borrow()
            .as_ref()
            .map(|manager| manager.emergency.epoch)
    }

    fn emergency_busy(&self) -> bool {
        self.manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| manager.window.global::<EmergencyState>().get_busy())
    }

    /// Swaps the list and detail panes when the sidebar crosses into or out of the section; both
    /// directions start from an empty pane, so nothing decrypted outlives a visit.
    pub(super) fn set_emergency_mode(&self, on: bool) {
        {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return;
            };
            if manager.window.get_emergency_mode() == on {
                return;
            }
            manager.window.set_emergency_mode(on);
            if on {
                manager.window.set_empty_kind(NO_EMPTY_STATE);
                manager.window.set_loading(false);
            }
        }
        if on {
            self.clear_detail();
        }
        self.reset_emergency();
    }

    fn reset_emergency(&self) {
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        manager.emergency = EmergencyPane::default();
        let state = manager.window.global::<EmergencyState>();
        state.set_rows(ModelRc::default());
        state.set_selected(-1);
        state.set_loading(false);
        state.set_busy(false);
        state.set_view(View::Nothing as i32);
        state.set_grant(EmergencyGrantView::default());
        state.set_fingerprint(SharedString::new());
        state.set_confirm(0);
        state.set_error(SharedString::new());
        clear_forms(&state);
        state.set_wait_options(labels(&WAIT_CHOICES));
        state.set_update_wait_options(ModelRc::default());
        state.set_viewer_title(SharedString::new());
        state.set_viewer_notice(SharedString::new());
        state.set_items(ModelRc::default());
        state.set_item_selected(-1);
        state.set_item_title(SharedString::new());
        state.set_item_fields(ModelRc::default());
    }

    pub(super) fn request_emergency_overview(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager
                .window
                .global::<EmergencyState>()
                .set_error(SharedString::new());
        }
        self.emergency_call(
            EmergencyRequest::Overview,
            true,
            |app, result| match result {
                Ok(EmergencyReply::Overview(overview)) => app.apply_overview(overview),
                Ok(_) => {}
                Err(error) => app.toast(viewmodel::error_text(&error), true),
            },
        );
    }

    pub(super) fn emergency_call(
        &self,
        request: EmergencyRequest,
        reading_list: bool,
        done: impl FnOnce(&Self, vk_vault::Result<EmergencyReply>) + 'static,
    ) {
        let Some(epoch) = self.emergency_epoch() else {
            return;
        };
        self.set_emergency_flag(reading_list, true);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.emergency(request).await },
            handler!(self, |app, result| {
                if app.emergency_epoch() == Some(epoch) {
                    app.set_emergency_flag(reading_list, false);
                    done(&app, result);
                }
            }),
        );
    }

    fn set_emergency_flag(&self, reading_list: bool, on: bool) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            let state = manager.window.global::<EmergencyState>();
            if reading_list {
                state.set_loading(on);
            } else {
                state.set_busy(on);
            }
        }
    }

    /// A change: refused offline, and followed by a fresh overview (the server decides the new
    /// status). `ok` runs first, to close whatever form sent it.
    fn emergency_write(
        &self,
        request: EmergencyRequest,
        success: vk_i18n::Message,
        ok: impl FnOnce(&Self) + 'static,
    ) {
        if self.emergency_busy() {
            return;
        }
        if self.vault.is_offline() {
            self.toast(vk_i18n::msg("emergency-offline-write"), true);
            return;
        }
        self.emergency_call(request, false, move |app, result| match result {
            Ok(_) => {
                ok(app);
                app.toast(success, false);
                app.request_emergency_overview();
            }
            Err(error) => app.emergency_failed(&error),
        });
    }

    pub(super) fn emergency_failed(&self, error: &vk_vault::Error) {
        let text = viewmodel::error_text(error);
        self.toast(text.clone(), true);
        if let Some(manager) = self.manager.borrow().as_ref()
            && manager.emergency.view.is_form()
        {
            self.show_text(
                &manager.window,
                |window| window.global::<EmergencyState>().get_error(),
                |window, text| window.global::<EmergencyState>().set_error(text),
                text,
            );
        }
    }

    fn apply_overview(&self, overview: EmergencyOverview) {
        {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            let pane = &mut manager.emergency;
            let kept = pane
                .selected
                .as_ref()
                .is_some_and(|id| view::find_grant(&overview, id).is_some());
            pane.overview = overview;
            if !kept {
                pane.selected = None;
                pane.fingerprint = None;
                if matches!(pane.view, View::Grant | View::Vault | View::Takeover) {
                    pane.view = View::Nothing;
                    pane.viewer = None;
                }
            }
        }
        self.render_emergency_rows();
        self.render_grant(false);
        self.sync_emergency_view();
    }

    /// Both groups as the search field filters them.
    pub(super) fn render_emergency_rows(&self) {
        let mut guard = self.manager.borrow_mut();
        let Some(manager) = guard.as_mut() else {
            return;
        };
        let query = manager.window.get_query();
        let pane = &mut manager.emergency;
        pane.rows = view::list_rows(&pane.overview, &query);
        let selected = pane.selected.as_ref().and_then(|id| {
            pane.rows
                .iter()
                .position(|row| row.grant.as_ref() == Some(id))
        });
        let state = manager.window.global::<EmergencyState>();
        state.set_rows(ModelRc::new(VecModel::from(
            pane.rows.iter().map(ui_row).collect::<Vec<_>>(),
        )));
        state.set_selected(selected.map_or(-1, to_i32));
    }

    fn render_grant(&self, reset_form: bool) {
        let guard = self.manager.borrow();
        let Some(manager) = guard.as_ref() else {
            return;
        };
        let pane = &manager.emergency;
        let Some((role, grant)) = pane
            .selected
            .as_ref()
            .and_then(|id| view::find_grant(&pane.overview, id))
        else {
            return;
        };
        let actions = view::actions(role, grant.status, grant.access);
        let state = manager.window.global::<EmergencyState>();
        state.set_grant(EmergencyGrantView {
            name: view::display_name(grant).into(),
            email: grant.email.as_str().into(),
            role_label: vk_i18n::t(match role {
                Role::Trusted => "emergency-role-trusted",
                Role::Granted => "emergency-role-granted",
            })
            .into(),
            status_label: view::status_label(grant.status).into(),
            tone: view::badge_tone(grant.status),
            access_label: view::access_label(grant.access).into(),
            wait_label: view::days_label(grant.wait_time_days).into(),
            notice: view::notice(role, grant).unwrap_or_default().into(),
            info: view::info(role, grant).unwrap_or_default().into(),
            can_resend: actions.resend,
            can_confirm: actions.confirm,
            can_update: actions.update,
            can_approve: actions.approve,
            can_reject: actions.reject,
            can_initiate: actions.initiate,
            can_view: actions.view,
            can_takeover: actions.takeover,
            can_remove: actions.remove,
            remove_label: view::remove_label(role).into(),
            is_leave: matches!(role, Role::Granted),
        });
        if reset_form {
            let options = view::wait_options(Some(grant.wait_time_days));
            state.set_update_wait_options(labels(&options));
            state.set_update_wait_index(
                view::wait_index(&options, grant.wait_time_days).map_or(0, to_i32),
            );
            state.set_update_access(access_index(grant.access));
        }
    }

    /// The selected contact in the current language; an open form keeps its values.
    pub(super) fn refresh_emergency_texts(&self) {
        self.render_grant(false);
        self.relabel_wait_options();
        self.relabel_viewer();
    }

    /// Replacing a list resets its index, so the choice is put back.
    fn relabel_wait_options(&self) {
        let guard = self.manager.borrow();
        let Some(manager) = guard.as_ref() else {
            return;
        };
        let state = manager.window.global::<EmergencyState>();
        let invite = state.get_invite_wait_index();
        state.set_wait_options(labels(&WAIT_CHOICES));
        state.set_invite_wait_index(invite);
        let pane = &manager.emergency;
        if let Some((_, grant)) = pane
            .selected
            .as_ref()
            .and_then(|id| view::find_grant(&pane.overview, id))
        {
            let update = state.get_update_wait_index();
            state.set_update_wait_options(labels(&view::wait_options(Some(grant.wait_time_days))));
            state.set_update_wait_index(update);
        }
    }

    fn sync_emergency_view(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            let state = manager.window.global::<EmergencyState>();
            state.set_view(manager.emergency.view as i32);
            state.set_fingerprint(
                manager
                    .emergency
                    .fingerprint
                    .as_deref()
                    .unwrap_or_default()
                    .into(),
            );
        }
    }

    pub(super) fn set_emergency_view(&self, next: View) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.emergency.view = next;
            let state = manager.window.global::<EmergencyState>();
            state.set_error(SharedString::new());
            state.set_confirm(0);
        }
        self.sync_emergency_view();
    }

    pub(super) fn selected_grant_id(&self) -> Option<Arc<str>> {
        self.manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.emergency.selected.clone())
    }

    fn select_grant_row(&self, row: i32) {
        {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            let pane = &mut manager.emergency;
            let Some(id) = usize::try_from(row)
                .ok()
                .and_then(|row| pane.rows.get(row))
                .and_then(|row| row.grant.clone())
            else {
                return;
            };
            pane.selected = Some(id);
            pane.fingerprint = None;
            pane.viewer = None;
            clear_forms(&manager.window.global::<EmergencyState>());
        }
        self.clear_viewer_ui();
        self.render_emergency_rows();
        self.render_grant(true);
        self.set_emergency_view(View::Grant);
    }

    fn move_emergency_selection(&self, delta: i32) -> bool {
        let next = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return false;
            };
            let pane = &manager.emergency;
            let grants: Vec<usize> = pane
                .rows
                .iter()
                .enumerate()
                .filter(|(_, row)| row.kind == RowKind::Grant)
                .map(|(index, _)| index)
                .collect();
            if grants.is_empty() {
                return true;
            }
            let current = pane.selected.as_ref().and_then(|id| {
                grants
                    .iter()
                    .position(|row| pane.rows[*row].grant.as_ref() == Some(id))
            });
            let last = to_i32(grants.len()) - 1;
            let target = current.map_or(if delta > 0 { 0 } else { last }, |current| {
                (to_i32(current) + delta).clamp(0, last)
            });
            grants.get(usize::try_from(target).unwrap_or(0)).copied()
        };
        if let Some(row) = next {
            self.select_grant_row(to_i32(row));
        }
        true
    }

    fn open_invite_form(&self) {
        if self.vault.is_offline() {
            self.toast(vk_i18n::msg("emergency-offline-write"), true);
            return;
        }
        self.clear_forms_ui();
        self.set_emergency_view(View::Invite);
    }

    fn open_accept_form(&self) {
        if self.vault.is_offline() {
            self.toast(vk_i18n::msg("emergency-offline-write"), true);
            return;
        }
        self.clear_forms_ui();
        self.set_emergency_view(View::Accept);
    }

    fn open_takeover_form(&self) {
        self.clear_forms_ui();
        self.set_emergency_view(View::Takeover);
    }

    fn clear_forms_ui(&self) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            clear_forms(&manager.window.global::<EmergencyState>());
        }
    }

    /// Leaves a form or the viewer for the grant it came from. Returns whether there was
    /// anything to leave.
    pub(super) fn emergency_back(&self) -> bool {
        let (current, fingerprint) = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return false;
            };
            (
                manager.emergency.view,
                manager.emergency.fingerprint.is_some(),
            )
        };
        match current {
            View::Vault => self.close_viewer(),
            View::Invite | View::Accept | View::Takeover => self.leave_form(),
            View::Grant if fingerprint => self.clear_fingerprint(),
            View::Grant | View::Nothing => return false,
        }
        true
    }

    fn leave_form(&self) {
        self.clear_forms_ui();
        let next = if self.selected_grant_id().is_some() {
            View::Grant
        } else {
            View::Nothing
        };
        self.set_emergency_view(next);
    }

    fn clear_fingerprint(&self) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.emergency.fingerprint = None;
        }
        self.sync_emergency_view();
    }

    fn drop_selection(&self) {
        if let Some(manager) = self.manager.borrow_mut().as_mut() {
            manager.emergency.selected = None;
            manager.emergency.fingerprint = None;
            manager.emergency.viewer = None;
        }
        self.clear_viewer_ui();
        self.render_emergency_rows();
        self.set_emergency_view(View::Nothing);
    }

    fn grant_request(
        &self,
        build: impl FnOnce(Arc<str>) -> EmergencyRequest,
        success: vk_i18n::Message,
        ok: impl FnOnce(&Self) + 'static,
    ) {
        if let Some(id) = self.selected_grant_id() {
            self.emergency_write(build(id), success, ok);
        }
    }

    fn reinvite_selected(&self) {
        self.grant_request(
            |id| EmergencyRequest::Reinvite { id },
            vk_i18n::msg("emergency-invite-resent"),
            |_| {},
        );
    }

    fn approve_selected(&self) {
        self.grant_request(
            |id| EmergencyRequest::Approve { id },
            vk_i18n::msg("emergency-access-approved"),
            |_| {},
        );
    }

    fn reject_selected(&self) {
        self.grant_request(
            |id| EmergencyRequest::Reject { id },
            vk_i18n::msg("emergency-request-rejected"),
            |_| {},
        );
    }

    fn initiate_selected(&self) {
        self.grant_request(
            |id| EmergencyRequest::Initiate { id },
            vk_i18n::msg("emergency-access-requested"),
            |_| {},
        );
    }

    fn remove_selected(&self) {
        let leaving = self.manager.borrow().as_ref().is_some_and(|manager| {
            manager
                .window
                .global::<EmergencyState>()
                .get_grant()
                .is_leave
        });
        let msg = vk_i18n::msg(if leaving {
            "emergency-left"
        } else {
            "emergency-contact-removed"
        });
        self.grant_request(
            |id| EmergencyRequest::Remove { id },
            msg,
            Self::drop_selection,
        );
    }

    fn request_fingerprint(&self) {
        let Some(id) = self.selected_grant_id() else {
            return;
        };
        if self.emergency_busy() {
            return;
        }
        self.emergency_call(
            EmergencyRequest::Fingerprint { id },
            false,
            |app, result| match result {
                Ok(EmergencyReply::Fingerprint(phrase)) => {
                    if let Some(manager) = app.manager.borrow_mut().as_mut() {
                        manager.emergency.fingerprint = Some(phrase);
                    }
                    app.sync_emergency_view();
                }
                Ok(_) => {}
                Err(error) => app.emergency_failed(&error),
            },
        );
    }

    fn confirm_selected(&self) {
        let phrase = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.emergency.fingerprint.clone());
        let (Some(fingerprint), Some(id)) = (phrase, self.selected_grant_id()) else {
            return;
        };
        self.emergency_write(
            EmergencyRequest::Confirm { id, fingerprint },
            vk_i18n::msg("emergency-contact-confirmed"),
            Self::clear_fingerprint,
        );
    }

    fn update_selected(&self) {
        let chosen = self.manager.borrow().as_ref().and_then(|manager| {
            let pane = &manager.emergency;
            let (_, grant) = view::find_grant(&pane.overview, pane.selected.as_ref()?)?;
            let state = manager.window.global::<EmergencyState>();
            let options = view::wait_options(Some(grant.wait_time_days));
            let days = *options.get(usize::try_from(state.get_update_wait_index()).ok()?)?;
            Some((
                Arc::clone(&grant.id),
                access_from_index(state.get_update_access()),
                days,
            ))
        });
        if let Some((id, access, wait_time_days)) = chosen {
            self.emergency_write(
                EmergencyRequest::Update {
                    id,
                    access,
                    wait_time_days,
                },
                vk_i18n::msg("emergency-changes-saved"),
                |_| {},
            );
        }
    }

    fn form_error(&self, text: vk_i18n::Message) {
        if let Some(manager) = self.manager.borrow().as_ref() {
            self.show_text(
                &manager.window,
                |window| window.global::<EmergencyState>().get_error(),
                |window, text| window.global::<EmergencyState>().set_error(text),
                text,
            );
        }
    }

    fn submit_invite(&self) {
        let (email, access, index) = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return;
            };
            let state = manager.window.global::<EmergencyState>();
            (
                state.get_invite_email().to_string(),
                access_from_index(state.get_invite_access()),
                state.get_invite_wait_index(),
            )
        };
        let email = match view::validate_invite_email(&email) {
            Ok(email) => email,
            Err(message) => {
                self.form_error(message);
                return;
            }
        };
        let Some(wait_time_days) = usize::try_from(index)
            .ok()
            .and_then(|index| WAIT_CHOICES.get(index))
            .copied()
        else {
            return;
        };
        self.emergency_write(
            EmergencyRequest::Invite {
                email,
                access,
                wait_time_days,
            },
            vk_i18n::msg("emergency-invite-sent"),
            Self::leave_form,
        );
    }

    fn submit_accept(&self) {
        let link = self
            .manager
            .borrow()
            .as_ref()
            .map(|manager| manager.window.global::<EmergencyState>().get_accept_link())
            .unwrap_or_default();
        match view::parse_invitation(&link) {
            Ok(invitation) => self.emergency_write(
                EmergencyRequest::Accept {
                    id: Arc::from(invitation.id),
                    token: invitation.token,
                },
                vk_i18n::msg("emergency-invite-accepted"),
                Self::leave_form,
            ),
            Err(error) => self.form_error(error.message()),
        }
    }

    fn submit_takeover(&self) {
        let (password, repeat) = {
            let guard = self.manager.borrow();
            let Some(manager) = guard.as_ref() else {
                return;
            };
            let state = manager.window.global::<EmergencyState>();
            (
                Zeroizing::new(state.get_takeover_password().to_string()),
                Zeroizing::new(state.get_takeover_repeat().to_string()),
            )
        };
        if let Err(message) = view::validate_new_password(&password, &repeat) {
            self.form_error(message);
            return;
        }
        if self.emergency_busy() {
            return;
        }
        let Some(id) = self.selected_grant_id() else {
            return;
        };
        if self.vault.is_offline() {
            self.toast(vk_i18n::msg("emergency-offline-write"), true);
            return;
        }
        self.clear_forms_ui();
        self.emergency_write(
            EmergencyRequest::Takeover {
                id,
                new_password: password,
            },
            vk_i18n::msg("emergency-master-changed"),
            Self::leave_form,
        );
    }

    /// Keys while the section is shown: arrows move between contacts, Escape backs out, `New`
    /// invites.
    pub(super) fn emergency_command(&self, command: Command) -> bool {
        match command {
            Command::Up => self.move_emergency_selection(-1),
            Command::Down => self.move_emergency_selection(1),
            Command::New => {
                self.open_invite_form();
                true
            }
            Command::Escape => self.emergency_escape(),
            Command::Settings
            | Command::FilterKind(_)
            | Command::Lock
            | Command::ToggleSidebar
            | Command::FocusSearch
            | Command::QuickPanel
            | Command::CloseWindow
            | Command::Quit => self.shared_command(command),
            _ => true,
        }
    }

    fn emergency_escape(&self) -> bool {
        if self.emergency_back() {
            return true;
        }
        let has_query = self
            .manager
            .borrow()
            .as_ref()
            .is_some_and(|manager| !manager.window.get_query().is_empty());
        if !has_query {
            return false;
        }
        if let Some(manager) = self.manager.borrow().as_ref() {
            manager.window.set_query(SharedString::new());
        }
        self.render_emergency_rows();
        true
    }
}
