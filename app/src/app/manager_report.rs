//! Password report: runs when a Reports entry needs one, off the UI thread, one run at a time.

use std::{sync::Arc, time::Duration};
use vk_i18n::Message;

use vk_vault::{
    Result, VaultService,
    model::{PasswordReport, ReportChecks},
};

use super::{App, handler};
use crate::{
    reports::{ReportKind, ReportView},
    viewmodel,
};

/// Quiet period after a vault change before a shown report runs again; a sync or a burst of
/// edits then costs one run.
const STALE_REPORT_DELAY: Duration = Duration::from_millis(500);

impl<S: VaultService> App<S> {
    /// A Reports entry was selected. The loaded report serves every entry its checks cover;
    /// selecting the entry already shown asks for a fresh one. Nothing starts beside a run in
    /// flight.
    pub(super) fn open_report(&self, kind: ReportKind, reselected: bool) {
        let wanted = self.manager.borrow().as_ref().is_some_and(|manager| {
            let covered = manager
                .report
                .as_ref()
                .is_some_and(|report| report.covers(kind));
            !manager.report_loading && (reselected || !covered)
        });
        if wanted {
            self.run_report_for(kind);
        }
    }

    fn enabled_checks(&self) -> ReportChecks {
        let settings = self.settings.borrow();
        ReportChecks {
            exposed: settings.check_exposed_passwords,
            site_breaches: settings.check_site_breaches,
        }
    }

    fn run_report_for(&self, kind: ReportKind) {
        let loaded = self
            .manager
            .borrow()
            .as_ref()
            .and_then(|manager| manager.report.as_ref().map(ReportView::checks));
        self.run_password_report(kind.run_checks(loaded, self.enabled_checks()));
    }

    fn run_password_report(&self, checks: ReportChecks) {
        {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            manager.report_loading = true;
            manager.report_stale = false;
        }
        let run = self.report_run.get().wrapping_add(1);
        self.report_run.set(run);
        let vault = Arc::clone(&self.vault);
        self.exec.spawn(
            async move { vault.password_report(checks).await },
            handler!(self, |app, result| app.report_done(run, checks, result)),
        );
    }

    fn report_done(&self, run: u64, checks: ReportChecks, result: Result<PasswordReport>) {
        if self.report_run.get() != run {
            return;
        }
        let (warning, rerun) = {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            manager.report_loading = false;
            let stale = std::mem::take(&mut manager.report_stale);
            let rerun = stale.then(|| manager.report_kind()).flatten();
            match result {
                Ok(_) if stale && rerun.is_none() => {
                    manager.report = None;
                    (None, None)
                }
                Ok(report) => {
                    let view = ReportView::new(&report, checks);
                    let warning = report_warning(&view, checks, manager.report_kind());
                    manager.report = Some(view);
                    (warning, rerun)
                }
                Err(error) => (Some(viewmodel::error_text(&error)), None),
            }
        };
        self.refresh_sidebar();
        self.refresh_list();
        if let Some(text) = warning {
            self.toast(text, true);
        }
        if let Some(kind) = rerun {
            self.run_report_for(kind);
        }
    }

    /// A report on screen runs again shortly; one that is not shown is dropped, as are the
    /// counts it put in the sidebar.
    pub(super) fn report_vault_changed(&self) {
        let shown = {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            if manager.report_loading {
                manager.report_stale = true;
                return;
            }
            if !manager.in_report() {
                manager.report = None;
                return;
            }
            true
        };
        if shown {
            self.report_refresh.start(
                slint::TimerMode::SingleShot,
                STALE_REPORT_DELAY,
                handler!(self, |app| app.refresh_stale_report()),
            );
        }
    }

    fn refresh_stale_report(&self) {
        let kind = self.manager.borrow_mut().as_mut().and_then(|manager| {
            if manager.report_loading {
                manager.report_stale = true;
                return None;
            }
            if !manager.in_report() {
                manager.report = None;
            }
            manager.report_kind()
        });
        self.refresh_sidebar();
        if let Some(kind) = kind {
            self.run_report_for(kind);
        }
    }

    /// A network-check setting (Pwned Passwords or breached sites) changed. Turning one off
    /// stops lookups in flight and drops a report that may hold its findings; a Reports entry
    /// still shown runs again without it.
    pub(super) fn report_setting_changed(&self, enabled: bool) {
        if enabled {
            self.refresh_sidebar();
            return;
        }
        {
            let mut guard = self.manager.borrow_mut();
            let Some(manager) = guard.as_mut() else {
                return;
            };
            manager.report = None;
            manager.report_stale = false;
            manager.report_loading = false;
        }
        self.forget_report_runs();
        // Also when this window started nothing: a run from a closed one may still be looking up.
        self.vault.cancel_password_report();
        self.refresh_sidebar();
        let kind = self
            .manager
            .borrow()
            .as_ref()
            .and_then(super::manager::Manager::report_kind);
        if let Some(kind) = kind {
            self.run_report_for(kind);
        }
        self.refresh_list();
    }

    /// Answers of runs started before now are ignored.
    pub(super) fn forget_report_runs(&self) {
        self.report_run.set(self.report_run.get().wrapping_add(1));
        self.report_refresh.stop();
    }
}

/// The shown entry's problem first: on Breached a failed Pwned lookup must not hide that the
/// list of breached sites is missing or old.
fn report_warning(
    view: &ReportView,
    checks: ReportChecks,
    shown: Option<ReportKind>,
) -> Option<Message> {
    let exposed = (checks.exposed && !view.checked(ReportKind::Exposed))
        .then(|| vk_i18n::msg("report-exposed-unchecked"));
    let sites = if !checks.site_breaches {
        None
    } else if view.checked(ReportKind::Breached) {
        view.site_breaches_as_of()
            .map(|day| vk_i18n::msg("report-sites-stale").with("date", day))
    } else {
        Some(vk_i18n::msg("report-sites-unchecked"))
    };
    if shown == Some(ReportKind::Breached) {
        sites.or(exposed)
    } else {
        exposed.or(sites)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const EXPOSED_UNCHECKED: &str = "Passwords could not be checked against known breaches";
    const SITES_UNCHECKED: &str = "The list of breached sites could not be loaded";

    const BOTH: ReportChecks = ReportChecks {
        exposed: true,
        site_breaches: true,
    };

    fn view(exposed: bool, sites: bool, as_of: Option<&str>) -> ReportView {
        ReportView::new(
            &PasswordReport {
                items: Vec::new(),
                exposed_checked: exposed,
                site_breaches_checked: sites,
                site_breaches_as_of: as_of.map(Arc::from),
            },
            BOTH,
        )
    }

    #[test]
    fn the_shown_entry_problem_comes_first() {
        let both_failed = view(false, false, None);
        assert_eq!(
            report_warning(&both_failed, BOTH, Some(ReportKind::Breached))
                .map(|text| text.to_string())
                .as_deref(),
            Some(SITES_UNCHECKED)
        );
        assert_eq!(
            report_warning(&both_failed, BOTH, Some(ReportKind::Exposed))
                .map(|text| text.to_string())
                .as_deref(),
            Some(EXPOSED_UNCHECKED)
        );
        assert_eq!(
            report_warning(&view(true, false, None), BOTH, Some(ReportKind::Exposed))
                .map(|text| text.to_string())
                .as_deref(),
            Some(SITES_UNCHECKED),
            "the other problem still shows when the shown entry is fine"
        );
    }

    #[test]
    fn an_old_list_is_named_and_checks_not_asked_for_say_nothing() {
        let stale = view(true, true, Some("2026-12-01"));
        assert_eq!(
            report_warning(&stale, BOTH, Some(ReportKind::Breached))
                .map(|text| text.to_string())
                .as_deref(),
            Some("The list of breached sites could not be updated; using the one from 2026-12-01")
        );
        assert_eq!(report_warning(&view(true, true, None), BOTH, None), None);
        let local = ReportChecks::default();
        assert_eq!(
            report_warning(&view(false, false, Some("x")), local, None),
            None
        );
    }
}
