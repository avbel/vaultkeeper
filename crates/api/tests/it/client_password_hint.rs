#![allow(clippy::unwrap_used)]

use crate::common;

use common::{EMAIL, client};
use serde_json::{Value, json};
use vk_api::Error;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};

async fn answer(status: u16, body: Value) -> Result<Option<String>, Error> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/accounts/password-hint"))
        .and(body_json(json!({ "email": EMAIL })))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    client(&server).request_password_hint(EMAIL).await
}

/// Vaultwarden's error shape (`err!`, `err_silent!`).
fn refusal(message: &str) -> Value {
    json!({
        "message": message,
        "error": "",
        "error_description": "",
        "validationErrors": { "": [message] },
        "errorModel": { "message": message, "object": "error" },
        "object": "error"
    })
}

#[tokio::test]
async fn a_server_with_mail_sends_the_hint_there() {
    assert_eq!(answer(200, Value::Null).await.unwrap(), None);
}

#[tokio::test]
async fn a_server_without_mail_shows_the_hint_in_its_error() {
    let shown = answer(400, refusal("Your password hint is: my first cat")).await;
    assert_eq!(shown.unwrap().as_deref(), Some("my first cat"));
}

#[tokio::test]
async fn any_other_refusal_stays_an_error_with_the_servers_text() {
    for text in [
        "Sorry, you have no password hint...",
        "This server is not configured to provide password hints.",
    ] {
        let error = answer(400, refusal(text)).await.unwrap_err();
        assert!(
            matches!(&error, Error::Server { status: 400, message } if message == text),
            "{error:?}"
        );
    }
}
