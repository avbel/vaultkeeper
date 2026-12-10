//! The password report and its cancel through `RemoteVault`, and a lock that must not wait
//! behind report calls holding every call slot.

#![cfg(unix)]

mod common;

use std::{sync::Arc, time::Duration};

use common::{Daemon, FakeVault, locked, unlocked};
use vk_vault::{
    Error, VaultService,
    model::{ReportChecks, SessionState, SiteBreachHit},
};

const LOCAL: ReportChecks = ReportChecks {
    exposed: false,
    site_breaches: false,
};
const EXPOSED: ReportChecks = ReportChecks {
    exposed: true,
    site_breaches: false,
};
const SITES: ReportChecks = ReportChecks {
    exposed: false,
    site_breaches: true,
};

async fn unlocked_pair() -> (Daemon, vk_ipc::RemoteVault) {
    let daemon = Daemon::start(FakeVault::new(unlocked(), 20)).await;
    let (vault, _events) = daemon.connect().await;
    (daemon, vault)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_password_report_round_trips_with_and_without_the_exposed_check() {
    let (daemon, vault) = unlocked_pair().await;
    let local = vault.password_report(LOCAL).await.expect("report");
    assert!(!local.exposed_checked);
    assert_eq!(local.items.len(), 1);
    assert_eq!(
        (
            local.items[0].weak,
            local.items[0].reused_group,
            local.items[0].exposed
        ),
        (Some(1), Some(0), None)
    );
    let full = vault.password_report(EXPOSED).await.expect("report");
    assert!(full.exposed_checked);
    assert_eq!(full.items[0].exposed, Some(42));
    assert!(!full.site_breaches_checked);
    assert_eq!(full.items[0].site_breach, None);
    let sites = vault.password_report(SITES).await.expect("report");
    assert!(sites.site_breaches_checked);
    assert_eq!(sites.site_breaches_as_of.as_deref(), Some("2026-12-01"));
    assert_eq!(
        sites.items[0].site_breach,
        Some(SiteBreachHit {
            title: "Adobe".into(),
            breach_date: "2013-10-04".into(),
            password_date: None,
        })
    );
    assert_eq!(
        daemon.fake.log(),
        [
            "password_report false false",
            "password_report true false",
            "password_report false true"
        ]
    );

    daemon.fake.set_state(locked());
    assert!(matches!(
        vault.password_report(LOCAL).await,
        Err(Error::Locked)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cancel_reaches_the_daemon() {
    let (daemon, vault) = unlocked_pair().await;
    tokio::task::spawn_blocking(move || vault.cancel_password_report())
        .await
        .expect("cancel");
    assert_eq!(daemon.fake.log(), ["cancel_password_report"]);
}

/// The daemon runs 8 calls at a time per connection; 12 held reports fill every slot and
/// queue the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_is_not_held_up_by_slow_reports_filling_every_slot() {
    let (daemon, vault) = unlocked_pair().await;
    let vault = Arc::new(vault);
    daemon.fake.hold_reports();
    let mut reports = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let vault = Arc::clone(&vault);
        reports.spawn(async move { vault.password_report(EXPOSED).await });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let locking = Arc::clone(&vault);
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || locking.lock()),
    )
    .await
    .expect("the lock went through while every slot was busy")
    .expect("lock");
    assert!(matches!(daemon.fake.state(), SessionState::Locked { .. }));

    daemon.fake.release_reports();
    while let Some(result) = reports.join_next().await {
        assert!(matches!(result.expect("task"), Err(Error::Locked)));
    }
}
