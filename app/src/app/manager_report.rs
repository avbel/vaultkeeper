//! Password report: runs when a Reports entry needs one, off the UI thread, one run at a time.

use std::{sync::Arc, time::Duration};

use vk_vault::{Result, VaultService, model::PasswordReport};

use super::{App, handler};
use crate::{
    reports::{ReportKind, ReportView},
    viewmodel,
};

/// Quiet period after a vault change before a shown report runs again; a sync or a burst of
/// edits then costs one run.
const STALE_REPORT_DELAY: Duration = Duration::from_millis(500);
const EXPOSED_UNCHECKED: &str = "Passwords could not be checked against known breaches";

impl<S: VaultService> App<S> {
    /// A Reports entry was selected. The loaded report serves every entry it covers; selecting
    /// the entry already shown asks for a fresh one. Nothing starts beside a run in flight.
    pub(super) fn open_report(&self, kind: ReportKind, reselected: bool) {
        let wanted = self.manager.borrow().as_ref().is_some_and(|manager| {
            let covered =
                manager.report.is_some() && (kind != ReportKind::Exposed || manager.report_exposed);
            !manager.report_loading && (reselected || !covered)
        });
        if wanted {
            self.run_password_report(kind == ReportKind::Exposed);
        }
    }

    /// Only the Exposed entry asks for the breach check; Reused and Weak never use the network.
    fn run_password_report(&self, exposed: bool) {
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
            async move { vault.password_report(exposed).await },
            handler!(self, |app, result| app.report_done(run, exposed, result)),
        );
    }

    fn report_done(&self, run: u64, exposed: bool, result: Result<PasswordReport>) {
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
                    let view = ReportView::new(&report);
                    let unchecked = exposed && !view.exposed_checked();
                    manager.report = Some(view);
                    manager.report_exposed = exposed;
                    (unchecked.then(|| EXPOSED_UNCHECKED.to_owned()), rerun)
                }
                Err(error) => (Some(viewmodel::error_text(&error)), None),
            }
        };
        self.refresh_sidebar();
        self.refresh_list();
        if let Some(text) = warning {
            self.toast(&text, true);
        }
        if let Some(kind) = rerun {
            self.run_password_report(kind == ReportKind::Exposed);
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
            self.run_password_report(kind == ReportKind::Exposed);
        }
    }

    /// The breach-check setting changed. Turning it off stops lookups in flight and drops a
    /// report that may hold breach counts; a Reports entry still shown runs again locally.
    pub(super) fn exposed_setting_changed(&self, enabled: bool) {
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
            manager.report_exposed = false;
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
            self.run_password_report(kind == ReportKind::Exposed);
        }
        self.refresh_list();
    }

    /// Answers of runs started before now are ignored.
    pub(super) fn forget_report_runs(&self) {
        self.report_run.set(self.report_run.get().wrapping_add(1));
        self.report_refresh.stop();
    }
}
