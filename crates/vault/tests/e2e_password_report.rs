//! The password report against the e2e Vaultwarden (scripts/e2e.sh), with a wiremock Pwned
//! Passwords service.

#![cfg(feature = "vw-it")]
#![allow(clippy::unwrap_used)]

mod support;

use support::{KdfChoice, TestVault, drafts, env, register};
use vk_vault::{VaultService, model::ItemId};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path},
};

#[tokio::test(flavor = "multi_thread")]
async fn the_password_report_finds_reused_weak_and_exposed_logins_on_a_real_server() {
    let pwned = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/range/5BAA6"))
        .and(header("Add-Padding", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493\r\n\
             00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n",
        ))
        .mount(&pwned)
        .await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n"),
        )
        .with_priority(5)
        .mount(&pwned)
        .await;

    let env = env();
    let account = register(&env, KdfChoice::Pbkdf2).await;
    let test = TestVault::with_pwned(url::Url::parse(&pwned.uri()).unwrap());
    test.login(&env.vw, &account).await;
    let vault = &test.vault;
    let shared = "shared-Passphrase-for-two-accounts-9";
    let leaked = vault
        .save(None, drafts::login("Leaked", "ada", "password"))
        .await
        .unwrap();
    let first = vault
        .save(None, drafts::login("First twin", "ada", shared))
        .await
        .unwrap();
    let second = vault
        .save(None, drafts::login("Second twin", "ada", shared))
        .await
        .unwrap();
    let unique = vault
        .save(
            None,
            drafts::login("Unique", "ada", "a-long-unique-Passphrase-77-zeta"),
        )
        .await
        .unwrap();

    let report = vault
        .password_report(vk_vault::model::ReportChecks {
            exposed: true,
            site_breaches: false,
        })
        .await
        .unwrap();
    assert!(report.exposed_checked);
    let find = |id: &ItemId| report.items.iter().find(|item| item.id == *id);
    let hit = find(&leaked).unwrap();
    assert!(hit.weak.is_some());
    assert_eq!(hit.exposed, Some(3_861_493));
    let group = find(&first).unwrap().reused_group;
    assert!(group.is_some());
    assert_eq!(group, find(&second).unwrap().reused_group);
    assert!(find(&unique).is_none());
}
