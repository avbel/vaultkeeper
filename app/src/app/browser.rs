//! Native browser prompt queue.

use std::{
    collections::{HashSet, VecDeque},
    ops::Range,
    sync::Arc,
    time::Duration,
};

use slint::{
    ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel,
    winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent},
};
use tokio::sync::oneshot;
use vk_ipc::{BrowserPrompt, BrowserReply};
use vk_vault::{
    VaultService,
    model::{Filter, ItemKind, ItemSummary, SessionState},
};
use zeroize::Zeroizing;

use super::{App, handler, hide, retire, show, show_prompt};
use crate::{
    rows::item_host,
    ui::{BrowserPairPrompt, BrowserPicker, BrowserPickerRow, BrowserSavePrompt},
};

#[derive(Debug)]
pub struct BrowserPromptRequest {
    pub prompt: BrowserPrompt,
    pub reply: oneshot::Sender<BrowserReply>,
}

struct Queued {
    id: u64,
    request: BrowserPromptRequest,
}

#[derive(Default)]
pub(super) struct BrowserQueue {
    next_id: u64,
    pending: VecDeque<Queued>,
    current: Option<Queued>,
    timer: Option<Timer>,
    rows: Vec<ItemSummary>,
    matched: HashSet<Arc<str>>,
    selected: Option<(ItemSummary, bool)>,
    /// What the user picked in a passkey prompt that waits for the master password.
    passkey_pick: Option<PasskeyPick>,
}

/// The login a passkey goes to, or a new one, held while the master password is asked.
#[derive(Clone)]
struct PasskeyPick(Option<Arc<str>>);

impl<S: VaultService> App<S> {
    pub fn request_browser_prompt(&self, request: BrowserPromptRequest) {
        let mut queue = self.browser.borrow_mut();
        queue.next_id += 1;
        let id = queue.next_id;
        let needs_unlock = matches!(
            request.prompt,
            BrowserPrompt::Fill { .. } | BrowserPrompt::FillCard { .. }
        ) && matches!(self.vault.state(), SessionState::Locked { .. });
        queue.pending.push_back(Queued { id, request });
        drop(queue);
        if needs_unlock {
            self.set_target(super::Target::None);
            self.request_unlock(super::unlock::UnlockView::LockWindow);
        } else {
            self.show_next_browser_prompt();
        }
    }

    pub(super) fn show_next_browser_prompt(&self) {
        if self.browser.borrow().current.is_some() {
            return;
        }
        if self.browser.borrow().pending.front().is_some_and(|queued| {
            matches!(
                queued.request.prompt,
                BrowserPrompt::Fill { .. } | BrowserPrompt::FillCard { .. }
            )
        }) && !matches!(self.vault.state(), SessionState::Unlocked { .. })
        {
            if matches!(self.vault.state(), SessionState::LoggedOut) {
                self.deny_all_browser();
            }
            return;
        }
        let Some(queued) = self.browser.borrow_mut().pending.pop_front() else {
            return;
        };
        if matches!(
            &queued.request.prompt,
            BrowserPrompt::Fill { .. } | BrowserPrompt::FillCard { .. }
        ) {
            self.show_browser_picker(queued);
            return;
        }
        if matches!(
            &queued.request.prompt,
            BrowserPrompt::Save { .. }
                | BrowserPrompt::AddAddress { .. }
                | BrowserPrompt::Passkey { .. }
        ) {
            self.show_browser_save(queued);
            return;
        }
        let BrowserPrompt::Pair { fingerprint, .. } = &queued.request.prompt else {
            // No password or login data is released for prompt kinds without a window.
            let _ = queued.request.reply.send(BrowserReply::Dismissed);
            self.show_next_browser_prompt();
            return;
        };
        let window = match BrowserPairPrompt::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create browser pairing prompt");
                let _ = queued.request.reply.send(BrowserReply::Dismissed);
                self.show_next_browser_prompt();
                return;
            }
        };
        self.apply_theme(&window);
        window.set_browser(browser_label(&queued.request.prompt));
        window.set_fingerprint(fingerprint.as_str().into());
        let id = queued.id;
        window.on_approve(handler!(self, |app| app
            .finish_browser(id, BrowserReply::PairApproved)));
        window.on_deny(handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)));
        self.dismiss_on_close(&window, id);
        let timer = Timer::default();
        timer.start(
            TimerMode::SingleShot,
            Duration::from_secs(60),
            handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)),
        );
        {
            let mut queue = self.browser.borrow_mut();
            queue.current = Some(queued);
            queue.timer = Some(timer);
        }
        show_prompt(&window, "browser pairing prompt");
        *self.browser_pair_prompt.borrow_mut() = Some(window);
    }

    fn show_browser_picker(&self, queued: Queued) {
        let (card_mode, host, insecure, initial, touch_id) = match &queued.request.prompt {
            BrowserPrompt::Fill {
                host,
                insecure,
                matches,
                touch_id,
                ..
            } => (false, host, *insecure, matches, *touch_id),
            BrowserPrompt::FillCard {
                host,
                insecure,
                cards,
                touch_id,
                ..
            } => (true, host, *insecure, cards, *touch_id),
            _ => return,
        };
        let window = match BrowserPicker::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create browser picker");
                let _ = queued.request.reply.send(BrowserReply::Dismissed);
                self.show_next_browser_prompt();
                return;
            }
        };
        self.apply_theme(&window);
        window.set_card_mode(card_mode);
        window.set_browser(browser_label(&queued.request.prompt));
        window.set_host(host.as_str().into());
        window.set_insecure(insecure);
        window.set_biometric(touch_id);
        let mut rows: Vec<ItemSummary> = initial.iter().cloned().map(Into::into).collect();
        let matched = rows.iter().map(|item| Arc::clone(&item.id.0)).collect();
        if !card_mode && rows.is_empty() {
            rows = self.site_name_suggestions(host);
        }
        let id = queued.id;
        window.on_search_edited(handler!(self, |app, text| app.search_browser(id, &text)));
        window.on_pick(handler!(self, |app, index| app.pick_browser(id, index)));
        window.on_confirm(handler!(self, |app| app.confirm_browser(id)));
        window.on_cancel_confirm(handler!(self, |app| app.cancel_browser_selection(id)));
        window.on_submit_password(handler!(self, |app, password| app
            .verify_browser_password(id, Zeroizing::new(password.to_string()))));
        window.on_dismiss(handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)));
        self.dismiss_on_close(&window, id);
        window.on_visible_range_changed(handler!(self, |app| app.schedule_site_icons()));
        self.dismiss_on_focus_loss(&window, id);
        let timer = Timer::default();
        timer.start(
            TimerMode::SingleShot,
            Duration::from_secs(60),
            handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)),
        );
        if let Some(origin) = self
            .hooks
            .placement
            .quick_panel_origin(window.get_panel_width(), window.get_panel_height())
        {
            window.window().set_position(origin);
        }
        {
            let mut queue = self.browser.borrow_mut();
            queue.rows = rows;
            queue.matched = matched;
            queue.selected = None;
            queue.current = Some(queued);
            queue.timer = Some(timer);
        }
        *self.browser_picker.borrow_mut() = Some(window.clone_strong());
        self.render_browser_rows(&window);
        show_prompt(&window, "browser picker");
    }

    fn render_browser_rows(&self, window: &BrowserPicker) {
        let queue = self.browser.borrow();
        let card_mode = queue.current.as_ref().is_some_and(|current| {
            matches!(current.request.prompt, BrowserPrompt::FillCard { .. })
        });
        let icons = &self.site_icons.cache;
        let rows: Vec<_> = queue
            .rows
            .iter()
            .map(|item| BrowserPickerRow {
                name: item.name.as_ref().into(),
                username: item.subtitle.as_ref().into(),
                other_site: !card_mode && !queue.matched.contains(&item.id.0),
                icon: if card_mode {
                    slint::Image::default()
                } else {
                    item_host(item)
                        .and_then(|host| icons.image(&host))
                        .unwrap_or_default()
                },
            })
            .collect();
        drop(queue);
        window.set_rows(ModelRc::new(VecModel::from(rows)));
        window.set_selected(0);
        if !card_mode {
            self.schedule_site_icons();
        }
    }

    /// Distinct icon hosts of the picker's rows on screen, top first.
    pub(super) fn browser_icon_hosts(&self) -> Vec<Arc<str>> {
        let Some(range) = self.browser_icon_range() else {
            return Vec::new();
        };
        let queue = self.browser.borrow();
        let end = range.end.min(queue.rows.len());
        let mut hosts: Vec<Arc<str>> = Vec::new();
        for host in queue.rows[range.start.min(end)..end]
            .iter()
            .filter_map(item_host)
        {
            if !hosts.iter().any(|known| known.as_ref() == host) {
                hosts.push(Arc::from(host));
            }
        }
        hosts
    }

    fn browser_icon_range(&self) -> Option<Range<usize>> {
        self.browser_picker.borrow().as_ref().map(|window| {
            let first = usize::try_from(window.get_first_visible()).unwrap_or(0);
            let count = usize::try_from(window.get_visible_count()).unwrap_or(0);
            first..first + count
        })
    }

    /// Shows `host`'s freshly loaded icon on the picker's rows of that site.
    pub(super) fn browser_icon_loaded(&self, host: &str) {
        let Some(image) = self.site_icons.cache.image(host) else {
            return;
        };
        let picker = self.browser_picker.borrow();
        let Some(window) = picker.as_ref() else {
            return;
        };
        let model = window.get_rows();
        let queue = self.browser.borrow();
        for (row, item) in queue.rows.iter().enumerate() {
            if item_host(item).is_some_and(|known| known == host)
                && let Some(mut data) = model.row_data(row)
            {
                data.icon = image.clone();
                model.set_row_data(row, data);
            }
        }
    }

    fn search_browser(&self, id: u64, query: &str) {
        let state = {
            let queue = self.browser.borrow();
            let Some(Queued {
                id: current,
                request: BrowserPromptRequest { prompt, .. },
            }) = queue.current.as_ref()
            else {
                return;
            };
            if *current != id {
                return;
            }
            match prompt {
                BrowserPrompt::Fill { matches, host, .. } => (
                    false,
                    matches
                        .iter()
                        .cloned()
                        .map(Into::into)
                        .collect::<Vec<ItemSummary>>(),
                    host.clone(),
                ),
                BrowserPrompt::FillCard { cards, host, .. } => (
                    true,
                    cards
                        .iter()
                        .cloned()
                        .map(Into::into)
                        .collect::<Vec<ItemSummary>>(),
                    host.clone(),
                ),
                _ => return,
            }
        };
        let (card_mode, initial, host) = state;
        let rows = if query.is_empty() {
            if !card_mode && initial.is_empty() {
                self.site_name_suggestions(&host)
            } else {
                initial
            }
        } else if card_mode {
            self.search_kind(query, ItemKind::Card)
        } else {
            self.matches_first(self.search_kind(query, ItemKind::Login))
        };
        self.browser.borrow_mut().rows = rows;
        if let Some(window) = self.browser_picker.borrow().as_ref() {
            self.render_browser_rows(window);
        }
    }

    fn search_kind(&self, query: &str, kind: ItemKind) -> Vec<ItemSummary> {
        match self.vault.search(
            query,
            &Filter {
                kind: Some(kind),
                ..Filter::default()
            },
        ) {
            Ok(items) => items
                .iter()
                .filter(|item| !item.deleted && !item.archived)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Logins saved for this site stay above the rest, whatever the search ranks first.
    fn matches_first(&self, found: Vec<ItemSummary>) -> Vec<ItemSummary> {
        let queue = self.browser.borrow();
        let (mut first, rest): (Vec<_>, Vec<_>) = found
            .into_iter()
            .partition(|item| queue.matched.contains(&item.id.0));
        first.extend(rest);
        first
    }

    /// Logins named after the site ("Google" for accounts.google.com) when no saved address
    /// matches it. Picking one still needs the other-site confirmation.
    fn site_name_suggestions(&self, host: &str) -> Vec<ItemSummary> {
        let Some(label) = site_label(host) else {
            return Vec::new();
        };
        let mut found = self.search_kind(&label, ItemKind::Login);
        found.truncate(SUGGESTIONS);
        found
    }

    fn pick_browser(&self, id: u64, index: i32) {
        let (item, other) = {
            let queue = self.browser.borrow();
            if queue
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
            {
                return;
            }
            let Some(item) = usize::try_from(index)
                .ok()
                .and_then(|index| queue.rows.get(index))
                .cloned()
            else {
                return;
            };
            let card_mode = queue.current.as_ref().is_some_and(|current| {
                matches!(current.request.prompt, BrowserPrompt::FillCard { .. })
            });
            let other = !card_mode && !queue.matched.contains(&item.id.0);
            (item, other)
        };
        let confirmation = if other {
            let host = item
                .primary_uri
                .as_deref()
                .and_then(|uri| url::Url::parse(uri).ok())
                .and_then(|url| url.host_str().map(vk_i18n::Message::from))
                .unwrap_or_else(|| vk_i18n::msg("browser-another-site"));
            let page_host = self
                .browser_picker
                .borrow()
                .as_ref()
                .map_or_else(String::new, |window| window.get_host().to_string());
            Some(
                vk_i18n::msg("browser-confirm-other-site")
                    .with("item", item.name.as_ref())
                    .with("savedHost", host)
                    .with("pageHost", page_host),
            )
        } else {
            None
        };
        self.browser.borrow_mut().selected = Some((item, other));
        if let Some(text) = confirmation {
            if let Some(window) = self.browser_picker.borrow().as_ref() {
                self.show_text(
                    window,
                    BrowserPicker::get_confirm_text,
                    BrowserPicker::set_confirm_text,
                    text,
                );
                window.set_confirm_other(true);
            }
        } else {
            self.confirm_browser(id);
        }
    }

    fn cancel_browser_selection(&self, id: u64) {
        if self
            .browser
            .borrow()
            .current
            .as_ref()
            .is_none_or(|current| current.id != id)
        {
            return;
        }
        self.browser.borrow_mut().selected = None;
        if let Some(window) = self.browser_picker.borrow().as_ref() {
            window.set_confirm_other(false);
        }
    }

    fn confirm_browser(&self, id: u64) {
        let (selected, card_mode) = {
            let queue = self.browser.borrow();
            let Some(current) = queue.current.as_ref() else {
                return;
            };
            if current.id != id {
                return;
            }
            let card_mode = matches!(current.request.prompt, BrowserPrompt::FillCard { .. });
            (queue.selected.clone(), card_mode)
        };
        let Some((item, other)) = selected else {
            return;
        };
        if item.reprompt {
            if let Some(window) = self.browser_picker.borrow().as_ref() {
                window.set_confirm_other(false);
                window.set_reprompt(true);
            }
        } else {
            let reply = if card_mode {
                BrowserReply::FillCard { item_id: item.id.0 }
            } else {
                BrowserReply::Fill {
                    item_id: item.id.0,
                    confirmed_other_site: other,
                }
            };
            self.finish_browser(id, reply);
        }
    }

    fn verify_browser_password(&self, id: u64, password: Zeroizing<String>) {
        if password.is_empty() {
            return;
        }
        let selected = {
            let queue = self.browser.borrow();
            if queue
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
            {
                return;
            }
            queue.selected.clone()
        };
        let Some((item, other)) = selected else {
            return;
        };
        if let Some(window) = self.browser_picker.borrow().as_ref() {
            window.set_password("".into());
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.verify_master_password(password).await },
            handler!(self, |app, result| {
                let card_mode = {
                    let queue = app.browser.borrow();
                    let valid = queue
                        .current
                        .as_ref()
                        .is_some_and(|current| current.id == id)
                        && queue
                            .selected
                            .as_ref()
                            .is_some_and(|(selected, selected_other)| {
                                selected.id == item.id && *selected_other == other
                            });
                    if !valid {
                        return;
                    }
                    queue.current.as_ref().is_some_and(|current| {
                        matches!(current.request.prompt, BrowserPrompt::FillCard { .. })
                    })
                };
                if matches!(result, Ok(true)) {
                    let reply = if card_mode {
                        BrowserReply::FillCard { item_id: item.id.0 }
                    } else {
                        BrowserReply::Fill {
                            item_id: item.id.0,
                            confirmed_other_site: other,
                        }
                    };
                    app.finish_browser(id, reply);
                } else if let Some(window) = app.browser_picker.borrow().as_ref() {
                    window.set_password("".into());
                    app.show_text(
                        window,
                        BrowserPicker::get_password_error,
                        BrowserPicker::set_password_error,
                        vk_i18n::msg("browser-wrong-password"),
                    );
                }
            }),
        );
    }

    /// The browser's name and "New login" in an open prompt; the choice made stays.
    pub(super) fn label_browser_prompt(&self) {
        let queue = self.browser.borrow();
        let Some(prompt) = queue
            .current
            .as_ref()
            .map(|current| &current.request.prompt)
        else {
            return;
        };
        if let Some(window) = self.browser_pair_prompt.borrow().as_ref() {
            window.set_browser(browser_label(prompt));
        }
        if let Some(window) = self.browser_picker.borrow().as_ref() {
            window.set_browser(browser_label(prompt));
        }
        if let Some(window) = self.browser_save_prompt.borrow().as_ref() {
            window.set_browser(browser_label(prompt));
            let index = window.get_choice_index();
            window.set_choices(choice_labels(prompt));
            window.set_choice_index(index);
        }
    }

    fn show_browser_save(&self, queued: Queued) {
        let mut passkey = None;
        let (host, username, update, item_name) = match &queued.request.prompt {
            BrowserPrompt::Passkey {
                host,
                save,
                user_name,
                ..
            } => {
                passkey = Some(*save);
                (host, sanitize_prompt_text(user_name), false, None)
            }
            BrowserPrompt::Save {
                host,
                username,
                update_of,
                choices,
                allow_new,
                ..
            } => (
                host,
                sanitize_prompt_text(username),
                update_of.is_some() || (!choices.is_empty() && !allow_new),
                None,
            ),
            BrowserPrompt::AddAddress { host, item, .. } => {
                (host, String::new(), false, Some(item.name.to_string()))
            }
            _ => return,
        };
        let window = match BrowserSavePrompt::new() {
            Ok(window) => window,
            Err(error) => {
                tracing::error!(%error, "cannot create browser save prompt");
                let _ = queued.request.reply.send(BrowserReply::Dismissed);
                self.show_next_browser_prompt();
                return;
            }
        };
        self.apply_theme(&window);
        window.set_browser(browser_label(&queued.request.prompt));
        window.set_host(host.as_str().into());
        window.set_username(username.into());
        window.set_update(update);
        set_update_target(&window, &queued.request.prompt);
        set_generated_flags(&window, &queued.request.prompt);
        window.set_address(item_name.is_some());
        window.set_passkey_save(passkey == Some(true));
        window.set_passkey_sign_in(passkey == Some(false));
        window.set_item_name(item_name.unwrap_or_default().into());
        window.set_choices(choice_labels(&queued.request.prompt));
        if let Some(index) = passkey_default_choice(&queued.request.prompt) {
            window.set_choice_index(index);
        }
        let id = queued.id;
        self.connect_save_answers(&window, id);
        window.on_dismiss(handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)));
        self.dismiss_on_close(&window, id);
        window.on_never(handler!(self, |app| app
            .finish_browser(id, BrowserReply::NeverForSite)));
        let timer = Timer::default();
        timer.start(
            TimerMode::SingleShot,
            Duration::from_secs(30),
            handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)),
        );
        {
            let mut queue = self.browser.borrow_mut();
            queue.current = Some(queued);
            queue.timer = Some(timer);
        }
        show(&window, "browser save prompt");
        *self.browser_save_prompt.borrow_mut() = Some(window);
    }

    fn save_browser(&self, id: u64, index: i32) {
        let target = {
            let queue = self.browser.borrow();
            let Some(Queued {
                id: current,
                request: BrowserPromptRequest { prompt, .. },
            }) = queue.current.as_ref()
            else {
                return;
            };
            if *current != id {
                return;
            }
            let (update_of, choices) = match prompt {
                BrowserPrompt::Save {
                    choices,
                    allow_new: true,
                    ..
                } if usize::try_from(index).ok() == Some(choices.len()) => {
                    drop(queue);
                    self.finish_browser(id, BrowserReply::Save { target: None });
                    return;
                }
                BrowserPrompt::Save {
                    update_of, choices, ..
                } => (update_of, choices),
                BrowserPrompt::Passkey {
                    save,
                    choices,
                    master_password,
                    ..
                } => {
                    let index = usize::try_from(index).ok();
                    let target = index
                        .and_then(|index| choices.get(index))
                        .map(|item| item.id.clone());
                    // Saving offers "New login" after the logins; signing in needs a choice.
                    if target.is_none() && !(*save && index == Some(choices.len())) {
                        return;
                    }
                    let master_password = *master_password;
                    drop(queue);
                    if master_password {
                        self.ask_passkey_password(id, target);
                    } else {
                        self.finish_browser(id, BrowserReply::Save { target });
                    }
                    return;
                }
                BrowserPrompt::AddAddress { item, .. } => {
                    let target = Some(item.id.clone());
                    drop(queue);
                    self.finish_browser(id, BrowserReply::Save { target });
                    return;
                }
                BrowserPrompt::Pair { .. }
                | BrowserPrompt::Fill { .. }
                | BrowserPrompt::FillCard { .. } => return,
            };
            if choices.is_empty() {
                update_of.as_ref().map(|item| item.id.clone())
            } else {
                let Some(item) = usize::try_from(index)
                    .ok()
                    .and_then(|index| choices.get(index))
                else {
                    return;
                };
                Some(item.id.clone())
            }
        };
        self.finish_browser(id, BrowserReply::Save { target });
    }

    fn connect_save_answers(&self, window: &BrowserSavePrompt, id: u64) {
        window.on_save(handler!(self, |app, index| app.save_browser(id, index)));
        window.on_submit_password(handler!(self, |app, password| app
            .verify_passkey_password(id, Zeroizing::new(password.to_string()))));
    }

    /// Without a biometric the passkey is confirmed with the master password, asked in this same
    /// window: the user just clicked in it, so what they type next cannot land in the page.
    fn ask_passkey_password(&self, id: u64, target: Option<Arc<str>>) {
        let timer = Timer::default();
        timer.start(
            TimerMode::SingleShot,
            Duration::from_secs(PASSWORD_STEP_SECONDS),
            handler!(self, |app| app.finish_browser(id, BrowserReply::Dismissed)),
        );
        {
            let mut queue = self.browser.borrow_mut();
            if queue
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
            {
                return;
            }
            if let Some(old) = queue.timer.replace(timer) {
                old.stop();
                retire(old);
            }
            queue.passkey_pick = Some(PasskeyPick(target));
        }
        if let Some(window) = self.browser_save_prompt.borrow().as_ref() {
            window.set_seconds_total(i32::try_from(PASSWORD_STEP_SECONDS).unwrap_or(60));
            window.set_seconds_left(i32::try_from(PASSWORD_STEP_SECONDS).unwrap_or(60));
            window.set_password_step(true);
        }
    }

    /// The daemon does not take the UI's word for this check: the vault records it, and the
    /// passkey ceremony asks the vault once the answer arrives.
    fn verify_passkey_password(&self, id: u64, password: Zeroizing<String>) {
        if password.is_empty() {
            return;
        }
        let target = {
            let queue = self.browser.borrow();
            if queue
                .current
                .as_ref()
                .is_none_or(|current| current.id != id)
            {
                return;
            }
            let Some(PasskeyPick(target)) = queue.passkey_pick.clone() else {
                return;
            };
            target
        };
        if let Some(window) = self.browser_save_prompt.borrow().as_ref() {
            window.set_password("".into());
            window.set_password_error("".into());
        }
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.verify_master_password(password).await },
            handler!(self, |app, result| {
                let current = app
                    .browser
                    .borrow()
                    .current
                    .as_ref()
                    .is_some_and(|current| current.id == id);
                if !current {
                    return;
                }
                match result {
                    Ok(true) => app.finish_browser(id, BrowserReply::Save { target }),
                    Ok(false) => {
                        app.set_passkey_password_error(vk_i18n::msg("browser-wrong-password"));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "master password check for a passkey failed");
                        app.set_passkey_password_error(vk_i18n::msg(
                            "browser-password-check-failed",
                        ));
                    }
                }
            }),
        );
    }

    fn set_passkey_password_error(&self, text: vk_i18n::Message) {
        if let Some(window) = self.browser_save_prompt.borrow().as_ref() {
            window.set_password("".into());
            self.show_text(
                window,
                BrowserSavePrompt::get_password_error,
                BrowserSavePrompt::set_password_error,
                text,
            );
        }
    }

    /// A compositor can close a prompt itself (Sway's `kill`); the request must not stay current
    /// behind a window that is gone until its timeout.
    fn dismiss_on_close(&self, window: &impl ComponentHandle, id: u64) {
        window.window().on_close_requested(handler!(
            self,
            slint::CloseRequestResponse::HideWindow,
            |app| {
                app.finish_browser(id, BrowserReply::Dismissed);
                slint::CloseRequestResponse::HideWindow
            }
        ));
    }

    fn finish_browser(&self, id: u64, reply: BrowserReply) {
        self.finish_browser_with(id, reply, true);
    }

    /// The user moved to another window: dismiss the picker without pulling the focus back to
    /// the browser, since they chose where it goes.
    fn dismiss_picker_on_focus_loss(&self, id: u64) {
        self.finish_browser_with(id, BrowserReply::Abandoned, false);
    }

    fn finish_browser_with(&self, id: u64, reply: BrowserReply, restore_focus: bool) {
        let request = {
            let mut queue = self.browser.borrow_mut();
            if queue.current.as_ref().is_none_or(|item| item.id != id) {
                return;
            }
            if let Some(timer) = queue.timer.take() {
                timer.stop();
                retire(timer);
            }
            queue.rows.clear();
            queue.matched.clear();
            queue.selected = None;
            queue.passkey_pick = None;
            queue.current.take().map(|item| item.request)
        };
        let return_to = request.as_ref().and_then(|request| match &request.prompt {
            BrowserPrompt::Save { return_to, .. }
            | BrowserPrompt::Fill { return_to, .. }
            | BrowserPrompt::FillCard { return_to, .. }
            | BrowserPrompt::Passkey { return_to, .. } => return_to.clone(),
            BrowserPrompt::Pair { .. } | BrowserPrompt::AddAddress { .. } => None,
        });
        if let Some(request) = request {
            let _ = request.reply.send(reply);
        }
        self.hooks.dock.hold_window_order();
        if let Some(window) = self.browser_pair_prompt.borrow_mut().take() {
            hide(&window);
            retire(window);
            self.window_closed();
        }
        if let Some(window) = self.browser_save_prompt.borrow_mut().take() {
            window.set_password("".into());
            hide(&window);
            retire(window);
            self.window_closed();
        }
        if let Some(window) = self.browser_picker.borrow_mut().take() {
            window.set_password("".into());
            hide(&window);
            retire(window);
            self.window_closed();
        }
        self.show_next_browser_prompt();
        if self.browser.borrow().current.is_some() {
            // The next prompt puts the windows back once it has the keys.
            return;
        }
        if restore_focus && let Some(target) = return_to {
            self.hooks.autotype.give_focus_back(&target);
            self.hooks.dock.restore_window_order();
        } else {
            self.hooks.dock.forget_window_order();
        }
    }

    /// Closes the picker when its window is deactivated, for example by a click in the page.
    /// Only a loss after the window had focus counts: showing it can move focus around first.
    fn dismiss_on_focus_loss(&self, window: &BrowserPicker, id: u64) {
        let app = std::rc::Weak::clone(&self.me);
        let mut focused = false;
        window
            .window()
            .on_winit_window_event(move |_, event| match event {
                WindowEvent::Focused(true) => {
                    focused = true;
                    EventResult::Propagate
                }
                WindowEvent::Focused(false) if focused => {
                    focused = false;
                    let app = std::rc::Weak::clone(&app);
                    // Not from inside the window's own event: the window is dropped on close.
                    Timer::single_shot(Duration::ZERO, move || {
                        if let Some(app) = app.upgrade() {
                            app.dismiss_picker_on_focus_loss(id);
                        }
                    });
                    EventResult::Propagate
                }
                _ => EventResult::Propagate,
            });
    }

    pub(super) fn deny_all_browser(&self) {
        let requests: Vec<_> = {
            let mut queue = self.browser.borrow_mut();
            if let Some(timer) = queue.timer.take() {
                timer.stop();
                retire(timer);
            }
            queue.rows.clear();
            queue.matched.clear();
            queue.selected = None;
            queue.passkey_pick = None;
            queue
                .current
                .take()
                .into_iter()
                .chain(queue.pending.drain(..))
                .map(|item| item.request)
                .collect()
        };
        for request in requests {
            let _ = request.reply.send(BrowserReply::Dismissed);
        }
        if let Some(window) = self.browser_pair_prompt.borrow_mut().take() {
            hide(&window);
            retire(window);
            self.window_closed();
        }
        if let Some(window) = self.browser_save_prompt.borrow_mut().take() {
            window.set_password("".into());
            hide(&window);
            retire(window);
            self.window_closed();
        }
        if let Some(window) = self.browser_picker.borrow_mut().take() {
            window.set_password("".into());
            hide(&window);
            retire(window);
            self.window_closed();
        }
    }

    pub(super) fn deny_browser_waiting_for_unlock(&self) {
        if !matches!(self.vault.state(), SessionState::Unlocked { .. }) {
            self.deny_all_browser();
        }
    }
}

const SUGGESTIONS: usize = 8;

/// Longer than the 30 s a plain answer gets: typing a password takes a while, and the daemon
/// waits 90 s for a passkey prompt.
const PASSWORD_STEP_SECONDS: u64 = 60;

/// Defense-in-depth in the UI process: page-supplied text loses control and BiDi characters.
fn sanitize_prompt_text(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .take(64)
        .collect()
}

/// The site a login is saved under, when it is not the page's own: the user sees where the
/// login they are about to overwrite belongs. Empty for a stored address without a web host
/// (an app URI, a `^…` regex rule). The scheme may be missing, as for `uri_match::matches`.
fn saved_site_note(saved_uri: Option<&str>, page_host: &str) -> String {
    let Some(saved_uri) = saved_uri.filter(|uri| !uri.is_empty()) else {
        return String::new();
    };
    let parsed = if saved_uri.contains("://") {
        url::Url::parse(saved_uri)
    } else {
        url::Url::parse(&format!("https://{saved_uri}"))
    };
    let Ok(parsed) = parsed else {
        return String::new();
    };
    let Some(saved_host) = parsed
        .host_str()
        .filter(|_| matches!(parsed.scheme(), "http" | "https"))
        .map(|host| host.trim_end_matches('.'))
    else {
        return String::new();
    };
    if saved_host.eq_ignore_ascii_case(page_host.trim_end_matches('.')) {
        return String::new();
    }
    sanitize_prompt_text(saved_host)
}

/// The site's own name: "google" for accounts.google.com. `None` for IP addresses, single-label
/// hosts and names too short to search by.
fn site_label(host: &str) -> Option<String> {
    let page = vk_vault::uri_match::PageUrl::new(&format!("https://{host}"), "/")?;
    let domain = page.registrable_domain();
    let (label, _) = domain.split_once('.')?;
    let is_address = domain.parse::<std::net::IpAddr>().is_ok();
    (!is_address && label.chars().count() >= 3).then(|| label.to_owned())
}

/// Where a new passkey goes unless the user picks: the login of the same account, otherwise a
/// new login, never some other login.
fn passkey_default_choice(prompt: &BrowserPrompt) -> Option<i32> {
    let BrowserPrompt::Passkey {
        save: true,
        user_name,
        choices,
        ..
    } = prompt
    else {
        return None;
    };
    let index = choices
        .iter()
        .position(|item| item.subtitle.as_ref() == user_name)
        .unwrap_or(choices.len());
    i32::try_from(index).ok()
}

fn browser_label(prompt: &BrowserPrompt) -> SharedString {
    let (browser, unverified) = match prompt {
        BrowserPrompt::Pair { browser, .. } => (browser, "daemon-browser-unverified"),
        BrowserPrompt::Fill { browser, .. }
        | BrowserPrompt::FillCard { browser, .. }
        | BrowserPrompt::Save { browser, .. }
        | BrowserPrompt::AddAddress { browser, .. }
        | BrowserPrompt::Passkey { browser, .. } => (browser, "browser-unverified"),
    };
    crate::viewmodel::browser_name(browser, unverified).into()
}

fn choice_labels(prompt: &BrowserPrompt) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(match prompt {
        BrowserPrompt::Passkey { choices, save, .. } => passkey_choices(choices, *save),
        BrowserPrompt::Save {
            choices, allow_new, ..
        } => save_choices(choices, *allow_new),
        _ => Vec::new(),
    }))
}

/// Sign-in lists the passkeys by login and account; saving lists the logins, then a new one.
fn save_choices(choices: &[vk_ipc::dto::ItemSummaryDto], allow_new: bool) -> Vec<SharedString> {
    let mut labels: Vec<SharedString> = choices
        .iter()
        .map(|item| item.name.as_ref().into())
        .collect();
    if allow_new {
        labels.push(vk_i18n::t("browser-new-login-choice").into());
    }
    labels
}

fn passkey_choices(choices: &[vk_ipc::dto::ItemSummaryDto], save: bool) -> Vec<SharedString> {
    let mut labels: Vec<SharedString> = choices
        .iter()
        .map(|item| {
            if item.subtitle.is_empty() {
                item.name.as_ref().into()
            } else {
                format!("{} · {}", item.name, item.subtitle).into()
            }
        })
        .collect();
    if save {
        labels.push(vk_i18n::t("browser-new-login-choice").into());
    }
    labels
}

fn set_update_target(window: &BrowserSavePrompt, prompt: &BrowserPrompt) {
    if let BrowserPrompt::Save {
        host,
        update_of: Some(item),
        ..
    } = prompt
    {
        window.set_update_target(sanitize_prompt_text(&item.name).into());
        window.set_update_target_site(saved_site_note(item.primary_uri.as_deref(), host).into());
    }
}

fn set_generated_flags(window: &BrowserSavePrompt, prompt: &BrowserPrompt) {
    if let BrowserPrompt::Save {
        generated,
        allow_new,
        ..
    } = prompt
    {
        window.set_generated(*generated);
        window.set_allow_new(*allow_new);
    }
}

#[cfg(test)]
mod sanitize_tests {
    use super::sanitize_prompt_text;

    #[test]
    fn separators_and_letter_marks_are_dropped() {
        assert_eq!(
            sanitize_prompt_text("a\u{061C}b\u{2028}c\u{2029}d\u{202E}e"),
            "abcde"
        );
    }
}

#[cfg(test)]
mod saved_site_note_tests {
    use super::saved_site_note;

    #[test]
    fn same_host_needs_no_note() {
        assert_eq!(
            saved_site_note(Some("https://Example.com/login"), "example.com"),
            ""
        );
    }

    #[test]
    fn other_host_is_named() {
        assert_eq!(
            saved_site_note(Some("https://accounts.example.org/x"), "example.com"),
            "accounts.example.org"
        );
    }

    #[test]
    fn missing_or_empty_uri_needs_no_note() {
        assert_eq!(saved_site_note(None, "example.com"), "");
        assert_eq!(saved_site_note(Some(""), "example.com"), "");
    }

    #[test]
    fn scheme_less_address_is_compared_by_host() {
        assert_eq!(saved_site_note(Some("example.com"), "example.com"), "");
        assert_eq!(
            saved_site_note(Some("example.com:8443/x"), "example.com"),
            ""
        );
        assert_eq!(saved_site_note(Some("Example.com./"), "example.com"), "");
        assert_eq!(
            saved_site_note(Some("other.org"), "example.com"),
            "other.org"
        );
    }

    #[test]
    fn address_without_a_web_host_needs_no_note() {
        assert_eq!(
            saved_site_note(Some("androidapp://com.example.app"), "example.com"),
            ""
        );
        assert_eq!(saved_site_note(Some("example org"), "example.com"), "");
        assert_eq!(
            saved_site_note(Some("^https://.*\\.example\\.com/$"), "example.com"),
            ""
        );
    }

    #[test]
    fn bidi_controls_are_dropped() {
        let note = saved_site_note(Some("https://a\u{202E}b.example.org"), "example.com");
        assert!(!note.contains('\u{202E}'));
    }
}

#[cfg(test)]
mod site_label_tests {
    use super::site_label;

    #[test]
    fn names_a_site_by_its_registrable_domain() {
        assert_eq!(site_label("accounts.google.com").as_deref(), Some("google"));
        assert_eq!(site_label("www.example.co.uk").as_deref(), Some("example"));
        assert_eq!(
            site_label("xn--e1afmkfd.xn--p1ai").as_deref(),
            Some("xn--e1afmkfd")
        );
    }

    #[test]
    fn has_no_name_for_addresses_local_hosts_and_short_names() {
        for host in [
            "127.0.0.1",
            "192.168.1.2",
            "localhost",
            "nas",
            "x.io",
            "[::1]",
        ] {
            assert_eq!(site_label(host), None, "{host}");
        }
    }

    #[test]
    fn prompt_text_sanitization_drops_control_and_bidi_characters() {
        assert_eq!(
            super::sanitize_prompt_text("al\u{202E}ice\n\r\u{0}@x"),
            "alice@x"
        );
        assert_eq!(
            super::sanitize_prompt_text(&"a".repeat(100))
                .chars()
                .count(),
            64
        );
    }
}
