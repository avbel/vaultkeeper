#![allow(clippy::unwrap_used)]

use crate::common;

use common::{access_token, client};
use serde_json::{Value, json};
use vk_api::{
    Error,
    models::{SendFileUpload, SendRequest, SendTextRequest},
};
use wiremock::{
    Mock, MockServer, Request, ResponseTemplate,
    matchers::{body_partial_json, header, method, path},
};

const ENC: &str = "2.bmFtZQ==|Y3Q=|bWFj";
const SEND_ID: &str = "6e1b3f6c-0f5c-4f2b-9d3e-1a2b3c4d5e6f";
const FILE_ID: &str = "f1a2b3c4d5e6";

fn bearer() -> String {
    format!("Bearer {}", access_token())
}

fn send_json(kind: u8) -> Value {
    json!({
        "id": SEND_ID,
        "accessId": "bjsfbA9cTyudPhorPE1ebw",
        "type": kind,
        "name": ENC,
        "key": ENC,
        "file": { "id": FILE_ID, "fileName": ENC },
        "revisionDate": "2026-11-11T10:00:00.000000Z",
        "deletionDate": "2026-11-18T10:00:00.000000Z",
    })
}

fn text_request() -> SendRequest {
    SendRequest {
        r#type: 0,
        name: ENC.into(),
        notes: None,
        key: ENC.into(),
        max_access_count: None,
        expiration_date: None,
        deletion_date: "2026-11-18T10:00:00.000000Z".into(),
        text: Some(SendTextRequest {
            text: ENC.into(),
            hidden: false,
        }),
        file: None,
        file_length: None,
        password: None,
        auth_type: 2,
        emails: None,
        disabled: false,
        hide_email: false,
    }
}

fn reservation(upload_type: u8, file_id: Option<&str>) -> SendFileUpload {
    let mut send = send_json(1);
    send["file"] = json!({ "id": file_id, "fileName": ENC });
    serde_json::from_value(json!({ "fileUploadType": upload_type, "sendResponse": send })).unwrap()
}

fn is_multipart_file(payload: &'static [u8], name: &'static str) -> impl Fn(&Request) -> bool {
    move |request: &Request| {
        let body = &request.body;
        let has = |needle: &[u8]| body.windows(needle.len()).any(|window| window == needle);
        has(b"name=\"data\"")
            && has(format!("filename=\"{name}\"").as_bytes())
            && has(payload)
            && request
                .headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("multipart/form-data"))
    }
}

#[tokio::test]
async fn create_send_posts_the_request_and_returns_the_server_send() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/sends"))
        .and(header("authorization", bearer().as_str()))
        .and(body_partial_json(json!({
            "type": 0, "name": ENC, "text": { "text": ENC, "hidden": false },
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(send_json(0)))
        .expect(1)
        .mount(&server)
        .await;

    let send = client(&server)
        .create_send(&access_token(), &text_request())
        .await
        .unwrap();

    assert_eq!(send.id, SEND_ID);
    assert_eq!(send.access_id, "bjsfbA9cTyudPhorPE1ebw");
}

#[tokio::test]
async fn update_send_puts_to_the_send_id_and_returns_the_server_send() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/sends/{SEND_ID}")))
        .and(header("authorization", bearer().as_str()))
        .and(body_partial_json(json!({ "name": ENC })))
        .respond_with(ResponseTemplate::new(200).set_body_json(send_json(0)))
        .expect(1)
        .mount(&server)
        .await;

    let send = client(&server)
        .update_send(&access_token(), SEND_ID, &text_request())
        .await
        .unwrap();

    assert_eq!(send.id, SEND_ID);
}

#[tokio::test]
async fn delete_send_issues_a_delete_and_reports_a_refusal() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!("/api/sends/{SEND_ID}")))
        .and(header("authorization", bearer().as_str()))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    client(&server)
        .delete_send(&access_token(), SEND_ID)
        .await
        .unwrap();

    let refusing = MockServer::start().await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({ "message": "gone" })))
        .mount(&refusing)
        .await;
    let error = client(&refusing)
        .delete_send(&access_token(), SEND_ID)
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Server { status: 404, .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn remove_send_password_puts_to_the_remove_password_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/api/sends/{SEND_ID}/remove-password")))
        .and(header("authorization", bearer().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(send_json(0)))
        .expect(1)
        .mount(&server)
        .await;

    let send = client(&server)
        .remove_send_password(&access_token(), SEND_ID)
        .await
        .unwrap();

    assert_eq!(send.id, SEND_ID);
}

#[tokio::test]
async fn upload_send_file_posts_the_multipart_field_data_with_the_encrypted_name() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/api/sends/{SEND_ID}/file/{FILE_ID}")))
        .and(header("authorization", bearer().as_str()))
        .and(is_multipart_file(b"cipher-bytes", "enc-name"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    client(&server)
        .upload_send_file(
            &access_token(),
            &reservation(0, Some(FILE_ID)),
            "enc-name",
            reqwest::Body::from(&b"cipher-bytes"[..]),
            12,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn upload_send_file_refuses_a_non_direct_reservation_without_a_request() {
    let server = MockServer::start().await;

    let error = client(&server)
        .upload_send_file(
            &access_token(),
            &reservation(1, Some(FILE_ID)),
            "enc-name",
            reqwest::Body::from(Vec::new()),
            0,
        )
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Decode(_)), "{error:?}");
    assert!(
        error.to_string().contains("direct Send file upload"),
        "{error}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn upload_send_file_needs_a_file_id_in_the_reservation() {
    let server = MockServer::start().await;

    for file_id in [None, Some("")] {
        let error = client(&server)
            .upload_send_file(
                &access_token(),
                &reservation(0, file_id),
                "enc-name",
                reqwest::Body::from(Vec::new()),
                0,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Decode(_)), "{file_id:?}: {error:?}");
        assert!(error.to_string().contains("file id"), "{error}");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}
