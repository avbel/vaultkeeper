//! The breached-sites report against a wiremock Vaultwarden and a wiremock Have I Been Pwned.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::common;

use std::{path::PathBuf, time::Duration};

use common::{Fake, harness_in_with_bases, timings};
use vk_vault::{
    VaultService,
    model::{LoginStep, PasswordReport, ReportChecks},
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const SITES: ReportChecks = ReportChecks {
    exposed: false,
    site_breaches: true,
};
const LOCAL: ReportChecks = ReportChecks {
    exposed: false,
    site_breaches: false,
};
const FILE: &str = "site-breaches.json";
const STRONG: &str = "a-long-unique-Passphrase-77-zeta";

const LIST: &str = r#"[
    {"Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com", "BreachDate": "2013-10-04",
     "DataClasses": ["Email addresses", "Passwords"]},
    {"Name": "Spam", "Title": "Spam", "Domain": "spam.com", "BreachDate": "2020-01-01",
     "DataClasses": ["Passwords"], "IsSpamList": true}
]"#;

async fn service(status: u16, body: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/breaches"))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .mount(&server)
        .await;
    server
}

fn temp_dir() -> PathBuf {
    std::env::temp_dir().join(format!("vk-mock-{}", uuid::Uuid::new_v4().simple()))
}

/// Five logins on breached and unbreached sites, with known and unknown password dates.
fn logins(fake: &Fake) -> Vec<vk_api::models::Cipher> {
    let dated =
        |id: &str, uris: &[(&str, Option<u8>)], revised: Option<&str>, created: Option<&str>| {
            let mut cipher = fake.login_with_uris(id, id, STRONG, uris);
            if let Some(login) = cipher.login.as_mut() {
                login.password_revision_date = revised.map(Into::into);
            }
            cipher.creation_date = created.map(Into::into);
            cipher
        };
    vec![
        dated(
            "old",
            &[("https://accounts.adobe.com/login", None)],
            Some("2012-05-01T10:00:00.000Z"),
            Some("2010-01-01T00:00:00Z"),
        ),
        dated(
            "changed",
            &[("adobe.com", None)],
            Some("2014-02-02T00:00:00Z"),
            Some("2010-01-01T00:00:00Z"),
        ),
        dated(
            "created",
            &[("adobe.com", Some(1))],
            None,
            Some("2013-01-01T00:00:00Z"),
        ),
        dated(
            "pattern",
            &[("https://accounts.adobe.com/.*", Some(4))],
            None,
            None,
        ),
        dated("spam", &[("https://spam.com", None)], None, None),
    ]
}

async fn signed_in(fake: &Fake, dir: PathBuf, hibp: &MockServer) -> common::Harness {
    signed_in_with(fake, dir, hibp, timings()).await
}

async fn signed_in_with(
    fake: &Fake,
    dir: PathBuf,
    hibp: &MockServer,
    timings: vk_vault::Timings,
) -> common::Harness {
    fake.mount_sync(logins(fake)).await;
    let base = url::Url::parse(&format!("{}/api/v3", hibp.uri())).unwrap();
    let harness = harness_in_with_bases(dir, timings, None, None, Some(base));
    let step = harness
        .vault
        .login(fake.request(), None, None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    harness
}

fn hit<'a>(report: &'a PasswordReport, id: &str) -> Option<&'a vk_vault::model::SiteBreachHit> {
    report
        .items
        .iter()
        .find(|item| &*item.id.0 == id)
        .and_then(|item| item.site_breach.as_ref())
}

async fn sent(server: &MockServer) -> usize {
    server.received_requests().await.unwrap().len()
}

fn write_copy(dir: &std::path::Path, fetched_at: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join(FILE),
        format!(
            r#"{{"fetched_at": "{fetched_at}", "breaches": [
                {{"title": "Adobe", "domain": "adobe.com", "date": "2013-10-04"}}]}}"#
        ),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn logins_whose_password_predates_a_breach_are_flagged() {
    let fake = Fake::start().await;
    let hibp = service(200, LIST).await;
    let harness = signed_in(&fake, temp_dir(), &hibp).await;

    let report = harness.vault.password_report(SITES).await.unwrap();
    assert!(report.site_breaches_checked);
    assert_eq!(report.site_breaches_as_of, None);
    let old = hit(&report, "old").expect("old password");
    assert_eq!(&*old.title, "Adobe");
    assert_eq!(&*old.breach_date, "2013-10-04");
    assert_eq!(old.password_date.as_deref(), Some("2012-05-01"));
    assert!(
        hit(&report, "changed").is_none(),
        "changed after the breach"
    );
    let created = hit(&report, "created").expect("falls back to the creation date");
    assert_eq!(created.password_date.as_deref(), Some("2013-01-01"));
    assert!(hit(&report, "pattern").is_none(), "a regex is not a site");
    assert!(hit(&report, "spam").is_none(), "spam lists do not count");
    assert!(
        report.items.iter().all(|item| item.weak.is_none()),
        "only breaches flag these strong passwords"
    );
    assert_eq!(sent(&hibp).await, 1);
    let request = &hibp.received_requests().await.unwrap()[0];
    assert_eq!(request.url.query(), None, "nothing about the vault is sent");

    let again = harness.vault.password_report(SITES).await.unwrap();
    assert!(hit(&again, "old").is_some());
    assert_eq!(sent(&hibp).await, 1, "a fresh copy is reused");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_opt_in_nothing_is_fetched() {
    let fake = Fake::start().await;
    let hibp = service(200, LIST).await;
    let harness = signed_in(&fake, temp_dir(), &hibp).await;

    let report = harness.vault.password_report(LOCAL).await.unwrap();
    assert!(!report.site_breaches_checked);
    assert!(report.items.iter().all(|item| item.site_breach.is_none()));
    assert_eq!(sent(&hibp).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_saved_copy_serves_a_new_session_and_a_stale_one_is_refreshed() {
    let fake = Fake::start().await;
    let hibp = service(200, LIST).await;
    let dir = temp_dir();
    let first = signed_in(&fake, dir.clone(), &hibp).await;
    first.vault.password_report(SITES).await.unwrap();
    let saved = std::fs::read(dir.join(FILE)).unwrap();
    drop(first);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(FILE), saved).unwrap();

    let second = signed_in(&fake, dir.clone(), &hibp).await;
    let report = second.vault.password_report(SITES).await.unwrap();
    assert!(hit(&report, "old").is_some());
    assert_eq!(sent(&hibp).await, 1, "read from the file");
    drop(second);

    let stale = (chrono::Utc::now() - chrono::Duration::days(2)).to_rfc3339();
    write_copy(&dir, &stale);
    let third = signed_in(&fake, dir, &hibp).await;
    let report = third.vault.password_report(SITES).await.unwrap();
    assert_eq!(report.site_breaches_as_of, None);
    assert_eq!(sent(&hibp).await, 2, "a two-day-old copy is fetched again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_refresh_falls_back_to_the_stale_copy_and_waits_before_retrying() {
    let fake = Fake::start().await;
    let hibp = service(503, "").await;
    let dir = temp_dir();
    let stale = chrono::Utc::now() - chrono::Duration::days(3);
    write_copy(&dir, &stale.to_rfc3339());
    let harness = signed_in(&fake, dir, &hibp).await;

    let report = harness.vault.password_report(SITES).await.unwrap();
    assert!(report.site_breaches_checked);
    let as_of = stale
        .with_timezone(&chrono::Local)
        .date_naive()
        .format("%Y-%m-%d")
        .to_string();
    assert_eq!(report.site_breaches_as_of.as_deref(), Some(as_of.as_str()));
    assert!(hit(&report, "old").is_some());
    assert_eq!(sent(&hibp).await, 1);

    harness.vault.password_report(SITES).await.unwrap();
    assert_eq!(sent(&hibp).await, 1, "no retry right after a failure");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_no_copy_a_failed_fetch_leaves_the_check_undone() {
    let fake = Fake::start().await;
    let hibp = service(500, "").await;
    let harness = signed_in(&fake, temp_dir(), &hibp).await;

    let report = harness.vault.password_report(SITES).await.unwrap();
    assert!(!report.site_breaches_checked);
    assert_eq!(report.site_breaches_as_of, None);
    assert!(report.items.iter().all(|item| item.site_breach.is_none()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupt_copy_is_ignored_and_fetched_again() {
    let fake = Fake::start().await;
    let hibp = service(200, LIST).await;
    let dir = temp_dir();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(FILE), b"{not json").unwrap();
    let harness = signed_in(&fake, dir, &hibp).await;

    let report = harness.vault.password_report(SITES).await.unwrap();
    assert!(hit(&report, "old").is_some());
    assert_eq!(sent(&hibp).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_during_the_fetch_ends_the_run() {
    let fake = Fake::start().await;
    let hibp = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(LIST)
                .set_delay(Duration::from_secs(5)),
        )
        .mount(&hibp)
        .await;
    let harness = signed_in(&fake, temp_dir(), &hibp).await;
    let started = std::time::Instant::now();
    let (outcome, ()) = tokio::join!(harness.vault.password_report(SITES), async {
        while hibp.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        harness.vault.lock();
    });
    assert!(
        matches!(outcome, Err(vk_vault::Error::Locked)),
        "{outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_fetch_is_retried_once_the_wait_is_over() {
    let fake = Fake::start().await;
    let hibp = service(503, "").await;
    let harness = signed_in_with(
        &fake,
        temp_dir(),
        &hibp,
        vk_vault::Timings {
            site_breaches_retry_after: Duration::ZERO,
            ..timings()
        },
    )
    .await;
    harness.vault.password_report(SITES).await.unwrap();
    harness.vault.password_report(SITES).await.unwrap();
    assert_eq!(sent(&hibp).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_fetch_sets_no_wait() {
    let fake = Fake::start().await;
    let hibp = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(LIST)
                .set_delay(Duration::from_secs(5)),
        )
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&hibp)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(LIST))
        .with_priority(5)
        .mount(&hibp)
        .await;
    let harness = signed_in(&fake, temp_dir(), &hibp).await;

    let (cancelled, ()) = tokio::join!(harness.vault.password_report(SITES), async {
        while hibp.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        harness.vault.cancel_password_report();
    });
    assert!(!cancelled.unwrap().site_breaches_checked);
    let next = harness.vault.password_report(SITES).await.unwrap();
    assert!(next.site_breaches_checked, "asked again at once");
    assert_eq!(sent(&hibp).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_copy_is_ignored_and_fetched_again() {
    let fake = Fake::start().await;
    let hibp = service(200, LIST).await;
    let dir = temp_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let file = std::fs::File::create(dir.join(FILE)).unwrap();
    file.set_len(33 << 20).unwrap();
    let harness = signed_in(&fake, dir, &hibp).await;

    let report = harness.vault.password_report(SITES).await.unwrap();
    assert!(hit(&report, "old").is_some());
    assert_eq!(sent(&hibp).await, 1);
}
