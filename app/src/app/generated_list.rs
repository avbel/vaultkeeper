//! The Generator's list of passwords generated in the browser that no login holds yet.

#![expect(
    clippy::redundant_closure_for_method_calls,
    reason = "GeneratorState borrows its window; the method path is not general over that lifetime"
)]

use slint::{ModelRc, VecModel};
use vk_vault::VaultService;

use super::{App, handler};
use crate::{
    hooks::{GeneratedDto, HookResult},
    ui::{GeneratorState, UnsavedRow},
};

impl<S: VaultService> App<S> {
    pub(super) fn bind_unsaved(&self, state: &GeneratorState<'_>) {
        state.on_copy_unsaved(handler!(self, |app, id| app.copy_unsaved(id)));
        state.on_save_unsaved(handler!(self, |app, id| app.save_unsaved(id)));
        state.on_forget_unsaved(handler!(self, |app, id| app.forget_unsaved(id)));
    }

    pub(super) fn refresh_unsaved(&self) {
        self.exec.spawn(
            self.hooks.generated.list(),
            handler!(self, |app, result| app.show_unsaved(result)),
        );
    }

    fn show_unsaved(&self, result: HookResult<Vec<GeneratedDto>>) {
        let entries = result.unwrap_or_else(|error| {
            tracing::warn!(%error, "cannot list the generated passwords");
            Vec::new()
        });
        let now = self.hooks.clock.unix_now();
        let rows: Vec<UnsavedRow> = entries
            .iter()
            .filter_map(|entry| {
                Some(UnsavedRow {
                    id: i32::try_from(entry.id).ok()?,
                    host: entry.host.as_str().into(),
                    age: age(now, entry.created_unix).into(),
                })
            })
            .collect();
        let model = ModelRc::new(VecModel::from(rows));
        self.for_each_generator(|state| state.set_unsaved(model.clone()));
    }

    fn unsaved_status(&self, text: vk_i18n::Message) {
        self.show_generator_text(
            |state| state.get_unsaved_status(),
            |state, text| state.set_unsaved_status(text),
            text,
        );
    }

    fn copy_unsaved(&self, id: i32) {
        let Ok(id) = u64::try_from(id) else {
            return;
        };
        self.exec.spawn(
            self.hooks.generated.reveal(id),
            handler!(self, |app, result| match result {
                Ok(password) => {
                    if app.copy_text(vk_i18n::msg("copy-label-generated-password"), &password) {
                        app.unsaved_status(vk_i18n::msg("generated-password-copied"));
                    }
                }
                Err(error) => {
                    app.unsaved_status(
                        vk_i18n::msg("generated-copy-failed").with("error", error.message()),
                    );
                }
            }),
        );
    }

    fn save_unsaved(&self, id: i32) {
        let Ok(id) = u64::try_from(id) else {
            return;
        };
        self.exec.spawn(
            self.hooks.generated.save(id),
            handler!(self, |app, result| {
                match result {
                    Ok(()) => app.unsaved_status(vk_i18n::msg("generated-saved-login")),
                    Err(error) => {
                        app.unsaved_status(
                            vk_i18n::msg("generated-save-failed").with("error", error.message()),
                        );
                    }
                }
                app.refresh_unsaved();
            }),
        );
    }

    fn forget_unsaved(&self, id: i32) {
        let Ok(id) = u64::try_from(id) else {
            return;
        };
        self.exec.spawn(
            self.hooks.generated.forget(id),
            handler!(self, |app, result| {
                if let Err(error) = result {
                    app.unsaved_status(
                        vk_i18n::msg("generated-remove-failed").with("error", error.message()),
                    );
                }
                app.refresh_unsaved();
            }),
        );
    }
}

fn age(now: u64, created: u64) -> String {
    let minutes = now.saturating_sub(created) / 60;
    match minutes {
        0 => vk_i18n::t("generated-age-just-now"),
        1..60 => vk_i18n::t1(
            "generated-age-minutes",
            "count",
            i64::try_from(minutes).unwrap_or(i64::MAX),
        ),
        _ => vk_i18n::t1(
            "generated-age-hours",
            "count",
            i64::try_from(minutes / 60).unwrap_or(i64::MAX),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::age;

    #[test]
    fn ages_read_in_minutes_then_hours() {
        assert_eq!(age(1_000, 1_000), "Just now");
        assert_eq!(age(1_000 + 5 * 60, 1_000), "5 min ago");
        assert_eq!(age(1_000 + 3 * 3600 + 59, 1_000), "3 h ago");
        assert_eq!(age(0, 1_000), "Just now");
    }
}
