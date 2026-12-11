//! Emergency access between two accounts of the e2e Vaultwarden (scripts/e2e.sh): invite by email,
//! accept from the mailed link, confirm after comparing fingerprints, request and approve
//! recovery, view the grantor's vault, then take the account over and log in with the new password.

#![cfg(feature = "vw-it")]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

mod support;

use std::sync::Arc;

use serde_json::Value;
use support::{KdfChoice, TestVault, env, eventually, mail_count, register};
use vk_vault::{
    VaultService,
    model::{
        EmergencyAccessType, EmergencyGrant, EmergencyReply, EmergencyRequest, EmergencyStatus,
        LoginRequest,
    },
};
use zeroize::Zeroizing;

const NEW_PASSWORD: &str = "emergency takeover passphrase";

async fn overview(vault: &impl VaultService) -> vk_vault::model::EmergencyOverview {
    match vault.emergency(EmergencyRequest::Overview).await.unwrap() {
        EmergencyReply::Overview(overview) => overview,
        _ => panic!("expected an overview"),
    }
}

fn only(grants: &[EmergencyGrant]) -> &EmergencyGrant {
    assert_eq!(grants.len(), 1, "exactly one grant");
    &grants[0]
}

/// The invitation mail carries a link whose query holds `id` and `token`.
async fn invite_link_token(env: &support::Env, to: &str, before: u64) -> (String, String) {
    let search = eventually(|| async {
        let mut url = env.mailpit.join("api/v1/search").unwrap();
        url.query_pairs_mut()
            .append_pair("query", &format!("to:\"{to}\""));
        let found: Value = env
            .http
            .get(url)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (found["messages_count"].as_u64().unwrap_or(0) > before).then_some(found)
    })
    .await;
    let id = search["messages"][0]["ID"].as_str().unwrap();
    let message: Value = env
        .http
        .get(env.mailpit.join(&format!("api/v1/message/{id}")).unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = message["Text"].as_str().unwrap();
    let link = text
        .split_whitespace()
        .find(|word| word.contains("token="))
        .unwrap_or_else(|| panic!("no link in mail: {text}"))
        .trim_matches(|c| c == '<' || c == '>' || c == '(' || c == ')');
    let query = link.split('?').nth(1).unwrap();
    let pair = |name: &str| {
        query
            .split('&')
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no {name} in {link}"))
            .to_owned()
    };
    (pair("id"), pair("token"))
}

struct Approved {
    grantor: TestVault,
    grantee: TestVault,
    grantor_email: String,
    grant_id: Arc<str>,
}

/// Invite, accept from the mailed link, confirm, request and approve: everything up to the point
/// where the grantee may act.
async fn approved_grant(env: &support::Env, access: EmergencyAccessType) -> Approved {
    let grantor_account = register(env, KdfChoice::Pbkdf2).await;
    let grantee_account = register(env, KdfChoice::Pbkdf2).await;
    let grantor = TestVault::new();
    let grantee = TestVault::new();
    grantor.login(&env.vw, &grantor_account).await;
    grantee.login(&env.vw, &grantee_account).await;
    grantor
        .vault
        .save(
            None,
            support::drafts::login("Family bank", "grantor", "hunter2"),
        )
        .await
        .unwrap();

    let before = mail_count(env, &grantee_account.email).await;
    grantor
        .vault
        .emergency(EmergencyRequest::Invite {
            email: grantee_account.email.clone(),
            access,
            wait_time_days: 1,
        })
        .await
        .unwrap();
    let (id, token) = invite_link_token(env, &grantee_account.email, before).await;

    // Vaultwarden lists a grant for the grantee only once the invitation is accepted.
    assert_eq!(overview(&grantee.vault).await.granted, Vec::new());
    grantee
        .vault
        .emergency(EmergencyRequest::Accept {
            id: Arc::from(id.as_str()),
            token,
        })
        .await
        .unwrap();

    let accepted = overview(&grantor.vault).await;
    let grant = only(&accepted.trusted);
    assert_eq!(grant.status, EmergencyStatus::Accepted);
    let grant_id = Arc::clone(&grant.id);
    let EmergencyReply::Fingerprint(phrase) = grantor
        .vault
        .emergency(EmergencyRequest::Fingerprint {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap()
    else {
        panic!("expected a fingerprint");
    };
    assert_eq!(phrase.split('-').count(), 5);
    grantor
        .vault
        .emergency(EmergencyRequest::Confirm {
            id: Arc::clone(&grant_id),
            fingerprint: phrase,
        })
        .await
        .unwrap();
    assert_eq!(
        only(&overview(&grantee.vault).await.granted).status,
        EmergencyStatus::Confirmed
    );

    grantee
        .vault
        .emergency(EmergencyRequest::Initiate {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap();
    assert_eq!(
        only(&overview(&grantor.vault).await.trusted).status,
        EmergencyStatus::RecoveryInitiated
    );
    grantor
        .vault
        .emergency(EmergencyRequest::Approve {
            id: Arc::clone(&grant_id),
        })
        .await
        .unwrap();
    Approved {
        grantor,
        grantee,
        grantor_email: grantor_account.email,
        grant_id,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_view_contact_reads_the_grantors_vault_and_cannot_take_it_over() {
    let env = env();
    let approved = approved_grant(&env, EmergencyAccessType::View).await;
    let EmergencyReply::Vault(vault) = approved
        .grantee
        .vault
        .emergency(EmergencyRequest::View {
            id: Arc::clone(&approved.grant_id),
        })
        .await
        .unwrap()
    else {
        panic!("expected a vault");
    };
    assert_eq!(vault.unreadable, 0);
    assert!(
        vault
            .items
            .iter()
            .any(|item| item.draft.name == "Family bank")
    );

    let refused = approved
        .grantee
        .vault
        .emergency(EmergencyRequest::Takeover {
            id: Arc::clone(&approved.grant_id),
            new_password: Zeroizing::new(NEW_PASSWORD.to_owned()),
        })
        .await;
    assert!(matches!(refused, Err(vk_vault::Error::Emergency(_))));
    drop(approved.grantor);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_takeover_contact_sets_a_new_master_password_the_grantor_can_log_in_with() {
    let env = env();
    let approved = approved_grant(&env, EmergencyAccessType::Takeover).await;
    let refused = approved
        .grantee
        .vault
        .emergency(EmergencyRequest::View {
            id: Arc::clone(&approved.grant_id),
        })
        .await;
    assert!(matches!(refused, Err(vk_vault::Error::Emergency(_))));

    approved
        .grantee
        .vault
        .emergency(EmergencyRequest::Takeover {
            id: Arc::clone(&approved.grant_id),
            new_password: Zeroizing::new(NEW_PASSWORD.to_owned()),
        })
        .await
        .unwrap();

    let fresh = TestVault::new();
    let step = fresh
        .vault
        .login(
            LoginRequest {
                server: env.vw.clone(),
                email: approved.grantor_email.clone(),
                password: Zeroizing::new(NEW_PASSWORD.to_owned()),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(step, vk_vault::model::LoginStep::Done);
    assert!(support::names(&fresh.vault).contains(&"Family bank".to_owned()));
    drop(approved.grantor);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grantor_can_reject_and_edit_a_grant_and_the_grantee_can_leave() {
    let env = env();
    let approved = approved_grant(&env, EmergencyAccessType::View).await;
    let id = || Arc::clone(&approved.grant_id);

    approved
        .grantor
        .vault
        .emergency(EmergencyRequest::Reject { id: id() })
        .await
        .unwrap();
    assert_eq!(
        only(&overview(&approved.grantee.vault).await.granted).status,
        EmergencyStatus::Confirmed
    );
    let refused = approved
        .grantee
        .vault
        .emergency(EmergencyRequest::View { id: id() })
        .await;
    assert!(matches!(refused, Err(vk_vault::Error::Emergency(_))));

    approved
        .grantor
        .vault
        .emergency(EmergencyRequest::Update {
            id: id(),
            access: EmergencyAccessType::Takeover,
            wait_time_days: 7,
        })
        .await
        .unwrap();
    let trusted = overview(&approved.grantor.vault).await;
    let grant = only(&trusted.trusted);
    assert_eq!(grant.access, EmergencyAccessType::Takeover);
    assert_eq!(grant.wait_time_days, 7);

    approved
        .grantee
        .vault
        .emergency(EmergencyRequest::Remove { id: id() })
        .await
        .unwrap();
    assert_eq!(overview(&approved.grantor.vault).await.trusted, Vec::new());
    assert_eq!(overview(&approved.grantee.vault).await.granted, Vec::new());
}
