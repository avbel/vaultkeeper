use std::time::Duration;

use reqwest::{
    RequestBuilder, Response, StatusCode,
    header::{HeaderMap, HeaderValue},
    redirect,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::{ParseError, Url};

use crate::{
    Error, Result,
    normalize::{normalize_keys, parse_normalized},
};

/// Limits of the API client. The defaults are the production values; tests shrink them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpTimeouts {
    pub connect: Duration,
    /// Whole-request limit of the ordinary endpoints (login, writes, folders).
    pub request: Duration,
    /// Longest silence while waiting for an ordinary endpoint's response.
    pub read: Duration,
    /// Upper bound for attachment transfers. The transfer client has no read timeout because
    /// reqwest applies it to the whole request-body upload until response headers arrive, which
    /// aborted any upload slower than 30 s.
    pub transfer: Duration,
    /// `/api/sync` of a large vault on a slow link: the server may take long before the first
    /// byte and the body is up to `MAX_SYNC_BODY_BYTES`.
    pub sync: Duration,
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            request: Duration::from_secs(30),
            read: Duration::from_secs(30),
            transfer: Duration::from_secs(3600),
            sync: Duration::from_secs(600),
        }
    }
}

/// `/api/sync` only: the whole vault in one JSON document. Parsing goes through a `Value`, so
/// the peak is a few times this.
pub(crate) const MAX_SYNC_BODY_BYTES: usize = 256 << 20;
/// Every other endpoint answers with one cipher, folder or token; Vaultwarden caps notes at
/// 10 000 characters, so this is generous.
const MAX_BODY_BYTES: usize = 8 << 20;
const MAX_ERROR_BODY_BYTES: usize = 64 << 10;
/// Server text shown to the user: one line, and short enough for a toast or a form error.
const MAX_MESSAGE_CHARS: usize = 300;

/// Vaultwarden hides every SSH key cipher (type 5) from `/api/sync` unless this header parses as
/// semver >= 2024.12.0, so reporting the crate version (0.1.0) would silently drop them. Since
/// 1.38 it also refuses to log a V2-encryption account in from a desktop client (device type 7)
/// below 2026.10.2; 2026.11.1 is the official desktop release that registers V2 accounts only.
pub(crate) const CLIENT_VERSION: &str = "2026.11.1";

pub(crate) struct Transport {
    base: Url,
    http: reqwest::Client,
    transfer: reqwest::Client,
    pub(crate) timeouts: HttpTimeouts,
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) body: Vec<u8>,
}

/// The TLS stack and redirect policy of every client this crate builds.
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_backend_rustls()
        .user_agent(concat!("vaultkeeper/", env!("CARGO_PKG_VERSION")))
        // Credentials and tokens must only ever go to the address the user configured.
        .redirect(redirect::Policy::none())
}

/// Reads a whole 200 reply of at most `cap` bytes. Any other status, and a body past the cap,
/// is an `Error::Server` naming `what`; errors never carry the URL.
pub(crate) async fn read_capped(mut response: Response, cap: usize, what: &str) -> Result<Vec<u8>> {
    let status = response.status();
    if status != StatusCode::OK {
        return Err(Error::Server {
            status: status.as_u16(),
            message: format!("{status} from {what}"),
        });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        if body.len() + chunk.len() > cap {
            return Err(Error::Server {
                status: status.as_u16(),
                message: format!("oversized reply from {what}"),
            });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

impl Transport {
    pub(crate) fn new(mut base: Url, device_type: u8, timeouts: HttpTimeouts) -> Result<Self> {
        if base.cannot_be_a_base() {
            return Err(ParseError::RelativeUrlWithCannotBeABaseBase.into());
        }
        base.set_query(None);
        base.set_fragment(None);
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }

        let mut headers = HeaderMap::new();
        headers.insert("device-type", HeaderValue::from(u16::from(device_type)));
        headers.insert("bitwarden-client-name", HeaderValue::from_static("desktop"));
        headers.insert(
            "bitwarden-client-version",
            HeaderValue::from_static(CLIENT_VERSION),
        );

        let builder = || {
            client_builder()
                .default_headers(headers.clone())
                .connect_timeout(timeouts.connect)
        };
        let http = builder()
            .timeout(timeouts.request)
            .read_timeout(timeouts.read)
            .build()?;
        let transfer = builder().build()?;
        Ok(Self {
            base,
            http,
            transfer,
            timeouts,
        })
    }

    pub(crate) fn endpoint(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| ParseError::RelativeUrlWithCannotBeABaseBase)?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    /// Resolves an attachment URL that is either relative to the server or absolute on the
    /// configured server's own origin. Anything else is refused before a request is made.
    pub(crate) fn resolve_same_origin(&self, raw: &str) -> Result<Url> {
        let url = match Url::parse(raw) {
            Ok(url) => url,
            Err(ParseError::RelativeUrlWithoutBase) => {
                self.base.join(raw.trim_start_matches('/'))?
            }
            Err(error) => return Err(error.into()),
        };
        // Checked after joining: `\\evil/x` and similar relative forms resolve to another host.
        if url.origin() == self.base.origin() {
            Ok(url)
        } else {
            Err(Error::UntrustedUrl(
                url.host_str().unwrap_or("<none>").to_owned(),
            ))
        }
    }

    pub(crate) fn get_transfer(&self, url: Url) -> RequestBuilder {
        self.transfer.get(url)
    }

    pub(crate) fn post_transfer(&self, url: Url) -> RequestBuilder {
        self.transfer.post(url)
    }

    pub(crate) fn get(&self, url: Url) -> RequestBuilder {
        self.http.get(url)
    }

    pub(crate) fn post(&self, url: Url) -> RequestBuilder {
        self.http.post(url)
    }

    pub(crate) fn put(&self, url: Url) -> RequestBuilder {
        self.http.put(url)
    }

    pub(crate) fn delete(&self, url: Url) -> RequestBuilder {
        self.http.delete(url)
    }

    pub(crate) async fn execute(&self, request: RequestBuilder) -> Result<Reply> {
        self.execute_capped(request, MAX_BODY_BYTES).await
    }

    /// Like [`Transport::execute`] with a different cap for a successful body.
    pub(crate) async fn execute_capped(
        &self,
        request: RequestBuilder,
        max_body_bytes: usize,
    ) -> Result<Reply> {
        let response = request.send().await?;
        read_reply(response, max_body_bytes).await
    }

    /// [`Transport::execute`] for a request whose URL carries a secret (a device-login access
    /// code): transport errors drop the URL from their message.
    pub(crate) async fn execute_sensitive(&self, request: RequestBuilder) -> Result<Reply> {
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        read_reply(response, MAX_BODY_BYTES).await
    }

    /// Sends a request whose URL carries a secret (attachment download tokens) and returns the
    /// still-unread response on success. Transport errors drop the URL from their message.
    pub(crate) async fn open_sensitive(&self, request: RequestBuilder) -> Result<Response> {
        let response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status().is_success() {
            return Ok(response);
        }
        Err(read_reply(response, MAX_BODY_BYTES).await?.failure())
    }
}

async fn read_reply(mut response: Response, max_body_bytes: usize) -> Result<Reply> {
    let status = response.status();
    let success = status.is_success();
    let limit = if success {
        max_body_bytes
    } else {
        MAX_ERROR_BODY_BYTES
    };
    let announced = response
        .content_length()
        .map_or(0, |len| usize::try_from(len).unwrap_or(limit));
    let mut body = Vec::with_capacity(announced.min(limit));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        if body.len() + chunk.len() > limit {
            if success {
                return Err(Error::Server {
                    status: status.as_u16(),
                    message: "response body too large".into(),
                });
            }
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Reply { status, body })
}

impl Reply {
    pub(crate) fn into_success(self) -> Result<Self> {
        if self.status.is_success() {
            Ok(self)
        } else {
            Err(self.failure())
        }
    }

    pub(crate) fn failure(&self) -> Error {
        if self.status == StatusCode::UNAUTHORIZED {
            Error::Unauthorized
        } else {
            self.error()
        }
    }

    pub(crate) fn json<T: DeserializeOwned>(self) -> Result<T> {
        parse_normalized(self.body)
    }

    pub(crate) fn error(&self) -> Error {
        let message = error_message(self.status, &self.body);
        if error_code(&self.body).as_deref() == Some(INVALID_CLIENT_VERSION) {
            return Error::ClientOutdated { message };
        }
        Error::Server {
            status: self.status.as_u16(),
            message,
        }
    }
}

/// The OAuth `error` code Vaultwarden (1.38+) and the official server send when the client's
/// `Bitwarden-Client-Version` is too old for the account.
const INVALID_CLIENT_VERSION: &str = "invalid_client_version";

/// The OAuth `error` code of an error body, when there is one.
fn error_code(body: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<Value>(body).ok()?;
    value
        .get("error")
        .and_then(Value::as_str)
        .filter(|code| !code.is_empty())
        .map(str::to_owned)
}

/// Vaultwarden fills `message` and `errorModel.message` and leaves `error`/`error_description`
/// as empty strings; the official server and token refresh failures use the latter two instead.
pub(crate) fn error_message(status: StatusCode, body: &[u8]) -> String {
    if status.is_redirection() {
        return "the server redirected the request; use its final address (including https://) \
                as the server URL"
            .into();
    }
    if let Ok(mut value) = serde_json::from_slice::<Value>(body) {
        normalize_keys(&mut value);
        if let Some(message) = message_candidates(&value).next() {
            return one_line(message);
        }
    }
    status
        .canonical_reason()
        .map_or_else(|| format!("HTTP {}", status.as_u16()), str::to_owned)
}

/// Collapses whitespace and control characters (a server can send a stack trace) and cuts the
/// text at [`MAX_MESSAGE_CHARS`].
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len().min(MAX_MESSAGE_CHARS * 4));
    let words = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty());
    let mut chars = 0;
    for word in words {
        if chars > 0 {
            line.push(' ');
            chars += 1;
        }
        for c in word.chars() {
            if chars == MAX_MESSAGE_CHARS {
                line.push('…');
                return line;
            }
            line.push(c);
            chars += 1;
        }
    }
    line
}

pub(crate) fn message_candidates(value: &Value) -> impl Iterator<Item = &str> {
    [
        value.get("message"),
        value.pointer("/errorModel/message"),
        value.get("error_description"),
        value.get("error"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, body: &str) -> Reply {
        Reply {
            status: StatusCode::from_u16(status).unwrap(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn only_the_invalid_client_version_code_is_a_client_refusal() {
        let refused = reply(
            400,
            r#"{"error":"invalid_client_version","error_description":"Please update your app to continue using Bitwarden","ErrorModel":{"Message":"Please update your app to continue using Bitwarden","Object":"error"}}"#,
        );
        assert!(matches!(
            refused.error(),
            Error::ClientOutdated { message } if message == "Please update your app to continue using Bitwarden"
        ));
        let missing = reply(
            400,
            r#"{"error":"version_header_missing","error_description":"No client version header found"}"#,
        );
        assert!(matches!(missing.error(), Error::Server { status: 400, .. }));
        let text = reply(400, "invalid_client_version");
        assert!(matches!(text.error(), Error::Server { .. }));
    }

    fn transport(base: &str) -> Transport {
        Transport::new(Url::parse(base).unwrap(), 7, HttpTimeouts::default()).unwrap()
    }

    #[test]
    fn endpoint_appends_segments_to_a_bare_host() {
        let url = transport("https://vault.example.com")
            .endpoint(&["api", "sync"])
            .unwrap();
        assert_eq!(url.as_str(), "https://vault.example.com/api/sync");
    }

    #[test]
    fn endpoint_keeps_a_path_prefix_with_or_without_trailing_slash() {
        for base in ["https://host.example/vw", "https://host.example/vw/"] {
            let url = transport(base)
                .endpoint(&["identity", "connect", "token"])
                .unwrap();
            assert_eq!(
                url.as_str(),
                "https://host.example/vw/identity/connect/token",
                "{base}"
            );
        }
    }

    #[test]
    fn endpoint_percent_encodes_identifier_segments() {
        let url = transport("https://h.example/")
            .endpoint(&["api", "ciphers", "a/b c"])
            .unwrap();
        assert_eq!(url.as_str(), "https://h.example/api/ciphers/a%2Fb%20c");
    }

    #[test]
    fn base_query_and_fragment_are_dropped() {
        let url = transport("https://h.example/?x=1#f")
            .endpoint(&["api", "sync"])
            .unwrap();
        assert_eq!(url.as_str(), "https://h.example/api/sync");
    }

    #[test]
    fn non_base_urls_are_rejected() {
        let result = Transport::new(
            Url::parse("mailto:a@b.example").unwrap(),
            7,
            HttpTimeouts::default(),
        );
        assert!(matches!(result, Err(Error::Url(_))));
    }

    #[test]
    fn same_origin_absolute_urls_pass_through() {
        let t = transport("https://h.example/vw/");
        let url = t
            .resolve_same_origin("https://h.example/vw/attachments/c/a?token=t")
            .unwrap();
        assert_eq!(url.as_str(), "https://h.example/vw/attachments/c/a?token=t");
    }

    #[test]
    fn relative_urls_resolve_against_the_base_path() {
        let t = transport("https://h.example/vw");
        let url = t.resolve_same_origin("/attachments/c/a?token=t").unwrap();
        assert_eq!(url.as_str(), "https://h.example/vw/attachments/c/a?token=t");
    }

    #[test]
    fn foreign_hosts_ports_and_schemes_are_refused() {
        let t = transport("https://h.example/");
        for raw in [
            "https://evil.example/attachments/c/a",
            "https://h.example:8443/attachments/c/a",
            "http://h.example/attachments/c/a",
            "https://h.example.evil.example/x",
        ] {
            let error = t.resolve_same_origin(raw).unwrap_err();
            assert!(matches!(error, Error::UntrustedUrl(_)), "{raw}: {error:?}");
        }
    }

    #[test]
    fn untrusted_host_error_does_not_leak_the_query_token() {
        let t = transport("https://h.example/");
        let error = t
            .resolve_same_origin("https://evil.example/x?token=SECRET")
            .unwrap_err();
        assert!(!error.to_string().contains("SECRET"));
    }

    #[test]
    fn protocol_relative_urls_cannot_escape_the_origin() {
        let t = transport("https://h.example/");
        let url = t.resolve_same_origin("//evil.example/x").unwrap();
        assert_eq!(url.host_str(), Some("h.example"));
    }

    #[test]
    fn crafted_relative_urls_never_leave_the_origin() {
        let t = transport("https://h.example/vw/");
        for raw in [
            "\\\\evil.example/x",
            "\\evil.example/x",
            " //evil.example/x",
            "\t//evil.example/x",
            "\n//evil.example/x",
            "/\\evil.example/x",
            "\\/evil.example/x",
            "http:\\\\evil.example/x",
        ] {
            match t.resolve_same_origin(raw) {
                Ok(url) => assert_eq!(url.origin(), t.base.origin(), "{raw:?} resolved to {url}"),
                Err(error) => assert!(
                    matches!(error, Error::UntrustedUrl(_) | Error::Url(_)),
                    "{raw:?}: {error:?}"
                ),
            }
        }
    }

    #[test]
    fn message_prefers_message_then_error_model_then_description_then_error() {
        let message = |json: &str| error_message(StatusCode::BAD_REQUEST, json.as_bytes());
        assert_eq!(
            message(
                r#"{"message":"a","errorModel":{"message":"b"},"error":"","error_description":""}"#
            ),
            "a"
        );
        assert_eq!(
            message(r#"{"message":"","errorModel":{"message":"b"}}"#),
            "b"
        );
        assert_eq!(message(r#"{"ErrorModel":{"Message":"c"}}"#), "c");
        assert_eq!(
            message(r#"{"error":"invalid_grant","error_description":"d"}"#),
            "d"
        );
        assert_eq!(message(r#"{"error":"invalid_grant"}"#), "invalid_grant");
    }

    #[test]
    fn non_json_bodies_fall_back_to_the_status_reason() {
        let html = b"<!DOCTYPE html><html><h1>422</h1></html>";
        assert_eq!(
            error_message(StatusCode::UNPROCESSABLE_ENTITY, html),
            "Unprocessable Entity"
        );
        assert_eq!(
            error_message(StatusCode::from_u16(599).unwrap(), b""),
            "HTTP 599"
        );
    }

    #[test]
    fn server_messages_are_shown_as_one_short_line() {
        let trace = format!(
            r#"{{"message":"Internal error:\n\tat db.rs:42\r\n\u0007{}"}}"#,
            "x".repeat(1000)
        );
        let message = error_message(StatusCode::INTERNAL_SERVER_ERROR, trace.as_bytes());
        assert!(
            message.starts_with("Internal error: at db.rs:42 xxx"),
            "{message}"
        );
        assert!(!message.contains(['\n', '\r', '\t', '\u{7}']), "{message}");
        assert_eq!(message.chars().count(), 301);
        assert!(message.ends_with("x…"), "{message}");
        let short = r#"{"message":"The client copy of this cipher is out of date."}"#;
        assert_eq!(
            error_message(StatusCode::BAD_REQUEST, short.as_bytes()),
            "The client copy of this cipher is out of date."
        );
    }

    #[test]
    fn redirects_get_an_actionable_message() {
        let message = error_message(StatusCode::MOVED_PERMANENTLY, b"");
        assert!(message.contains("redirected"), "{message}");
    }

    #[tokio::test]
    async fn a_success_body_of_exactly_the_cap_is_read_and_one_more_byte_is_refused() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{method, path},
        };

        let server = MockServer::start().await;
        for (route, len) in [("/at", 1000), ("/over", 1001)] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; len]))
                .mount(&server)
                .await;
        }
        let t = transport(&server.uri());

        let at = t.endpoint(&["at"]).unwrap();
        let reply = t.execute_capped(t.get(at), 1000).await.unwrap();
        assert_eq!(reply.body.len(), 1000);

        let over = t.endpoint(&["over"]).unwrap();
        let Err(error) = t.execute_capped(t.get(over), 1000).await else {
            panic!("an oversized body was accepted");
        };
        assert!(
            matches!(&error, Error::Server { status: 200, message } if message.contains("too large")),
            "{error:?}"
        );
    }
}
