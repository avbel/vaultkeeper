#![allow(clippy::unwrap_used)]

use crate::common;

use common::{DEVICE_ID, EMAIL, ExactForm, access_token, client, client_for, login_fields};
use serde_json::json;
use vk_api::{AuthRequestLogin, Error, LoginOutcome};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path, query_param},
};

const REQUEST_ID: &str = "5c2b2e0a-6a0e-4f7e-9d48-1b6c1f0f9a11";
const ACCESS_CODE: &str = "Ab3dEf6hIj9kLm2nOp5qRs8tU";

/// The shape Vaultwarden 1.37 answers every auth-request endpoint with.
fn auth_request(approved: Option<bool>, key: Option<&str>) -> serde_json::Value {
    json!({
        "id": REQUEST_ID,
        "publicKey": "cHVibGlj",
        "requestDeviceType": "Linux Desktop",
        "requestIpAddress": "192.0.2.7",
        "key": key,
        "masterPasswordHash": null,
        "creationDate": "2026-12-04T10:00:00.000000Z",
        "responseDate": null,
        "requestApproved": approved,
        "origin": "https://vault.example.com",
        "object": "auth-request"
    })
}

fn login() -> AuthRequestLogin<'static> {
    AuthRequestLogin {
        id: REQUEST_ID,
        access_code: ACCESS_CODE,
    }
}

#[tokio::test]
async fn creating_a_request_posts_the_key_code_and_this_device() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .and(header("device-type", "7"))
        .and(body_json(json!({
            "email": EMAIL,
            "publicKey": "cHVibGlj",
            "deviceIdentifier": DEVICE_ID,
            "accessCode": ACCESS_CODE,
            "type": 0,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(Some(false), None)))
        .expect(1)
        .mount(&server)
        .await;

    let created = client(&server)
        .create_auth_request(EMAIL, "cHVibGlj", ACCESS_CODE)
        .await
        .unwrap();

    assert_eq!(created.id, REQUEST_ID);
    assert_eq!(created.request_device_type, "Linux Desktop");
    assert_eq!(created.request_approved, Some(false));
    assert_eq!(created.key, None);
}

#[tokio::test]
async fn an_unknown_device_is_refused_with_the_server_message() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/auth-requests"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "message": "AuthRequest doesn't exist",
            "errorModel": {"message": "AuthRequest doesn't exist", "object": "error"},
            "object": "error"
        })))
        .mount(&server)
        .await;

    let refused = client(&server)
        .create_auth_request(EMAIL, "cHVibGlj", ACCESS_CODE)
        .await;

    match refused {
        Err(Error::Server {
            status: 400,
            message,
        }) => {
            assert_eq!(message, "AuthRequest doesn't exist");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn the_requester_polls_with_its_access_code() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}/response")))
        .and(query_param("code", ACCESS_CODE))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(auth_request(Some(true), Some("4.a2V5"))),
        )
        .expect(1)
        .mount(&server)
        .await;

    let answer = client(&server)
        .auth_request_response(REQUEST_ID, ACCESS_CODE)
        .await
        .unwrap();

    assert_eq!(answer.request_approved, Some(true));
    assert_eq!(answer.key.as_deref(), Some("4.a2V5"));
}

#[tokio::test]
async fn a_failed_poll_does_not_put_the_access_code_in_its_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);

    let error = client_for(&base)
        .auth_request_response(REQUEST_ID, ACCESS_CODE)
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Http(_)), "{error:?}");
    assert!(
        !format!("{error} {error:?}").contains(ACCESS_CODE),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_token_grant_sends_the_access_code_and_request_id() {
    let server = MockServer::start().await;
    let mut fields = login_fields();
    for (name, value) in &mut fields {
        if *name == "password" {
            *value = ACCESS_CODE.to_owned();
        }
    }
    fields.push(("authRequest", REQUEST_ID.to_owned()));
    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(ExactForm(fields))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": access_token(),
            "expires_in": 7200,
            "refresh_token": "refresh",
            "Key": null,
            "PrivateKey": "2.aXY=|Y3Q=|bWFj",
        })))
        .expect(1)
        .mount(&server)
        .await;

    let outcome = client(&server)
        .login_with_auth_request(EMAIL, &login(), None, None)
        .await
        .unwrap();

    assert!(matches!(outcome, LoginOutcome::Success(_)));
}

#[tokio::test]
async fn the_email_code_for_a_device_login_carries_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/two-factor/send-email-login"))
        .and(body_json(json!({
            "email": EMAIL,
            "deviceIdentifier": DEVICE_ID,
            "authRequestId": REQUEST_ID,
            "authRequestAccessCode": ACCESS_CODE,
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    client(&server)
        .send_email_login_for_auth_request(EMAIL, &login())
        .await
        .unwrap();
}

#[tokio::test]
async fn pending_requests_are_listed_with_the_session() {
    let server = MockServer::start().await;
    let token = access_token();
    Mock::given(method("GET"))
        .and(path("/api/auth-requests/pending"))
        .and(header("authorization", format!("Bearer {token}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [auth_request(None, None)],
            "continuationToken": null,
            "object": "list"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let pending = client(&server).pending_auth_requests(&token).await.unwrap();

    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_ip_address, "192.0.2.7");
    assert_eq!(pending[0].request_approved, None);
}

#[tokio::test]
async fn approving_sends_the_encrypted_key_and_denying_an_empty_one() {
    let server = MockServer::start().await;
    let token = access_token();
    Mock::given(method("PUT"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}")))
        .and(body_json(json!({
            "deviceIdentifier": DEVICE_ID,
            "key": "4.a2V5",
            "masterPasswordHash": null,
            "requestApproved": true,
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(auth_request(Some(true), Some("4.a2V5"))),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/auth-requests/{REQUEST_ID}")))
        .and(body_json(json!({
            "deviceIdentifier": DEVICE_ID,
            "key": "",
            "masterPasswordHash": null,
            "requestApproved": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(auth_request(None, None)))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    client
        .answer_auth_request(&token, REQUEST_ID, Some("4.a2V5"))
        .await
        .unwrap();
    client
        .answer_auth_request(&token, REQUEST_ID, None)
        .await
        .unwrap();
}
