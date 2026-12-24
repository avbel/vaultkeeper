//! The password report against a wiremock Vaultwarden and a wiremock Pwned Passwords service.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::common;

use std::time::{Duration, Instant};

use common::{Fake, PASSWORD, harness_in_with, harness_with_pwned, timings};
use vk_vault::{
    Error, Timings, VaultService,
    model::{LoginStep, PasswordReport, ReportChecks},
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path, path_regex},
};
use zeroize::Zeroizing;

// SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
const LEAKED_PREFIX: &str = "5BAA6";
const LEAKED_SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";
const LEAKED_COUNT: u32 = 3_861_493;
const LOCAL: ReportChecks = ReportChecks {
    exposed: false,
    site_breaches: false,
};
const EXPOSED: ReportChecks = ReportChecks {
    exposed: true,
    site_breaches: false,
};
const UNIQUE: &str = "a-long-unique-Passphrase-77-zeta";
const SHARED: &str = "shared-Passphrase-for-two-accounts-9";

async fn pwned_service() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/range/{LEAKED_PREFIX}")))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{LEAKED_SUFFIX}:{LEAKED_COUNT}\r\n\
             00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n"
        )))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/range/[0-9A-F]{5}$"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("0018A45C4D1DEF81644B54AB7F969B88D65:2\r\n"),
        )
        .with_priority(5)
        .mount(&server)
        .await;
    server
}

fn four_logins(fake: &Fake) -> Vec<vk_api::models::Cipher> {
    vec![
        fake.login("leaked", "Leaked", "password"),
        fake.login("unique", "Unique", UNIQUE),
        fake.login("twin1", "Twin 1", SHARED),
        fake.login("twin2", "Twin 2", SHARED),
    ]
}

/// The four logins above plus `extra` more, each with its own strong password.
fn many_logins(fake: &Fake, extra: usize) -> Vec<vk_api::models::Cipher> {
    let mut ciphers = four_logins(fake);
    ciphers.extend((0..extra).map(|index| {
        fake.login(
            &format!("many{index}"),
            &format!("Many {index}"),
            &format!("distinct-Passphrase-{index}-of-many-Logins"),
        )
    }));
    ciphers
}

async fn signed_in(fake: &Fake, pwned: &MockServer) -> common::Harness {
    fake.mount_sync(four_logins(fake)).await;
    sign_in(
        harness_with_pwned(url::Url::parse(&pwned.uri()).unwrap()),
        fake,
    )
    .await
}

async fn sign_in(harness: common::Harness, fake: &Fake) -> common::Harness {
    let step = harness
        .vault
        .login(fake.request(), None, None)
        .await
        .unwrap();
    assert_eq!(step, LoginStep::Done);
    harness
}

fn item<'a>(
    report: &'a PasswordReport,
    id: &str,
) -> Option<&'a vk_vault::model::PasswordReportItem> {
    report.items.iter().find(|item| &*item.id.0 == id)
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_opt_in_nothing_is_sent_and_reuse_and_weakness_are_reported() {
    let fake = Fake::start().await;
    let pwned = pwned_service().await;
    let harness = signed_in(&fake, &pwned).await;

    let report = harness.vault.password_report(LOCAL).await.unwrap();
    assert!(!report.exposed_checked);
    assert!(item(&report, "leaked").is_some_and(|i| i.weak.is_some() && i.exposed.is_none()));
    assert!(item(&report, "unique").is_none());
    let twin1 = item(&report, "twin1").unwrap().reused_group;
    assert!(twin1.is_some());
    assert_eq!(twin1, item(&report, "twin2").unwrap().reused_group);
    assert!(pwned.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_breach_check_sends_only_deduplicated_prefixes_and_caches_until_lock() {
    let fake = Fake::start().await;
    let pwned = pwned_service().await;
    let harness = signed_in(&fake, &pwned).await;

    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert!(report.exposed_checked);
    assert_eq!(item(&report, "leaked").unwrap().exposed, Some(LEAKED_COUNT));
    assert!(
        item(&report, "unique").is_none(),
        "an unlisted suffix is not exposed"
    );
    assert!(item(&report, "twin1").is_some_and(|i| i.exposed.is_none()));

    let requests = pwned.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3, "four logins, three distinct passwords");
    for request in &requests {
        let segments: Vec<_> = request
            .url
            .path()
            .trim_start_matches('/')
            .split('/')
            .collect();
        assert_eq!(segments[0], "range");
        assert_eq!(segments[1].len(), 5);
        assert!(
            segments[1]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        );
        assert_eq!(segments.len(), 2);
        assert_eq!(request.url.query(), None);
        assert_eq!(request.body, Vec::<u8>::new());
        assert_eq!(request.headers.get("add-padding").unwrap(), "true");
        assert!(request.headers.get("authorization").is_none());
    }
    let mut prefixes: Vec<_> = requests.iter().map(|r| r.url.path().to_owned()).collect();
    prefixes.sort();
    prefixes.dedup();
    assert_eq!(prefixes.len(), 3);

    let again = harness.vault.password_report(EXPOSED).await.unwrap();
    assert_eq!(again, report);
    assert_eq!(
        pwned.received_requests().await.unwrap().len(),
        3,
        "answered from the cache"
    );

    harness.vault.lock();
    harness
        .vault
        .unlock_with_password(Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    harness.vault.password_report(EXPOSED).await.unwrap();
    assert_eq!(
        pwned.received_requests().await.unwrap().len(),
        6,
        "a lock forgets the cache"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_service_leaves_the_local_findings_and_marks_the_check_unfinished() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .and(header("add-padding", "true"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&pwned)
        .await;
    let harness = signed_in(&fake, &pwned).await;

    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert!(!report.exposed_checked);
    assert!(item(&report, "leaked").is_some_and(|i| i.weak.is_some() && i.exposed.is_none()));
    assert!(item(&report, "twin1").is_some_and(|i| i.reused_group.is_some()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_vault_has_no_report() {
    let fake = Fake::start().await;
    let pwned = pwned_service().await;
    let harness = signed_in(&fake, &pwned).await;
    harness.vault.lock();
    assert!(matches!(
        harness.vault.password_report(EXPOSED).await,
        Err(Error::Locked)
    ));
    assert!(pwned.received_requests().await.unwrap().is_empty());
}

async fn paths(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect()
}

/// With the four base logins, 9 distinct passwords and so 9 range prefixes: more than the 4
/// requests that run at a time.
const EXTRA: usize = 6;
const PREFIXES: usize = 3 + EXTRA;
const AT_A_TIME: usize = 4;

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_during_the_lookups_ends_the_report_and_sends_nothing_more() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
        .up_to_n_times(AT_A_TIME as u64)
        .with_priority(1)
        .mount(&pwned)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .with_priority(5)
        .mount(&pwned)
        .await;
    fake.mount_sync(many_logins(&fake, EXTRA)).await;
    let harness = sign_in(
        harness_with_pwned(url::Url::parse(&pwned.uri()).unwrap()),
        &fake,
    )
    .await;

    let (report, ()) = tokio::join!(harness.vault.password_report(EXPOSED), async {
        while pwned.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        harness.vault.lock();
    });
    assert!(matches!(report, Err(Error::Locked)), "{report:?}");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let sent = paths(&pwned).await.len();
    assert!(
        sent <= AT_A_TIME,
        "only the requests already in flight went out, {sent}"
    );

    harness
        .vault
        .unlock_with_password(Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert!(report.exposed_checked);
    assert_eq!(
        paths(&pwned).await.len(),
        sent + PREFIXES,
        "nothing from the locked run reached the cache"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_item_with_a_new_revision_is_looked_up_again() {
    let fake = Fake::start().await;
    let pwned = pwned_service().await;
    let harness = signed_in(&fake, &pwned).await;
    harness.vault.password_report(EXPOSED).await.unwrap();
    assert_eq!(paths(&pwned).await.len(), 3);

    let mut ciphers = four_logins(&fake);
    ciphers[0].revision_date = "2026-11-09T08:00:00.000Z".into();
    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fake.sync_body(ciphers)))
        .with_priority(1)
        .mount(&fake.server)
        .await;
    harness.vault.sync().await.unwrap();

    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert_eq!(item(&report, "leaked").unwrap().exposed, Some(LEAKED_COUNT));
    let sent = paths(&pwned).await;
    assert_eq!(sent.len(), 4, "only the changed item is looked up again");
    assert_eq!(sent[3], format!("/range/{LEAKED_PREFIX}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_throttled_lookup_stops_the_check_and_keeps_the_local_findings() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/range/{LEAKED_PREFIX}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("{LEAKED_SUFFIX}:{LEAKED_COUNT}\r\n")),
        )
        .with_priority(1)
        .mount(&pwned)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429).set_delay(Duration::from_millis(200)))
        .with_priority(5)
        .mount(&pwned)
        .await;
    fake.mount_sync(many_logins(&fake, EXTRA)).await;
    let harness = sign_in(
        harness_with_pwned(url::Url::parse(&pwned.uri()).unwrap()),
        &fake,
    )
    .await;

    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert!(!report.exposed_checked);
    assert!(
        item(&report, "leaked").is_some_and(|i| i.weak.is_some() && i.exposed.is_none()),
        "no partial breach counts"
    );
    let twin = item(&report, "twin1").unwrap().reused_group;
    assert!(twin.is_some());
    assert_eq!(twin, item(&report, "twin2").unwrap().reused_group);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sent = paths(&pwned).await.len();
    assert!(sent < PREFIXES, "the check stopped early, {sent} sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_check_gives_up_at_its_deadline_and_keeps_the_local_findings() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&pwned)
        .await;
    fake.mount_sync(four_logins(&fake)).await;
    let harness = sign_in(
        harness_in_with(
            std::env::temp_dir().join(format!("vk-mock-{}", uuid::Uuid::new_v4().simple())),
            Timings {
                pwned_deadline: Duration::from_millis(300),
                ..timings()
            },
            None,
            Some(url::Url::parse(&pwned.uri()).unwrap()),
        ),
        &fake,
    )
    .await;

    let started = Instant::now();
    let report = harness.vault.password_report(EXPOSED).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(!report.exposed_checked);
    assert!(item(&report, "leaked").is_some_and(|i| i.weak.is_some() && i.exposed.is_none()));
    assert!(item(&report, "twin1").is_some_and(|i| i.reused_group.is_some()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_ends_the_lookups_and_returns_the_report_unchecked() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&pwned)
        .await;
    fake.mount_sync(many_logins(&fake, EXTRA)).await;
    let harness = sign_in(
        harness_with_pwned(url::Url::parse(&pwned.uri()).unwrap()),
        &fake,
    )
    .await;

    let started = Instant::now();
    let (report, ()) = tokio::join!(harness.vault.password_report(EXPOSED), async {
        while pwned.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        harness.vault.cancel_password_report();
    });
    let report = report.unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(!report.exposed_checked);
    assert!(item(&report, "twin1").is_some_and(|i| i.reused_group.is_some()));
    assert!(paths(&pwned).await.len() <= AT_A_TIME);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_also_ends_a_run_still_waiting_for_its_turn() {
    let fake = Fake::start().await;
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&pwned)
        .await;
    fake.mount_sync(many_logins(&fake, EXTRA)).await;
    let harness = sign_in(
        harness_with_pwned(url::Url::parse(&pwned.uri()).unwrap()),
        &fake,
    )
    .await;

    let started = Instant::now();
    let (first, second, ()) = tokio::join!(
        harness.vault.password_report(EXPOSED),
        async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            harness.vault.password_report(EXPOSED).await
        },
        async {
            while pwned.received_requests().await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            harness.vault.cancel_password_report();
        }
    );
    assert!(!first.unwrap().exposed_checked);
    assert!(!second.unwrap().exposed_checked);
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(paths(&pwned).await.len() <= AT_A_TIME);
}
