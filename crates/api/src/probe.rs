//! Session-less server checks: `GET /alive` proves a Vaultwarden-style server answers (the login
//! screen's check and the offline probe), `GET /api/version` names its release ("1.37.5", a JSON
//! string). Built with the API client's TLS and redirect setup, so a server the API trusts is
//! also reachable here.

use std::time::Duration;

use url::Url;

use crate::{Error, Result, http::client_builder, validate_server_url};

/// The version body is a short JSON string; anything longer is not what we asked for.
const MAX_VERSION_BODY: usize = 128;
const MAX_VERSION_LEN: usize = 40;

pub struct Prober {
    http: reqwest::Client,
    alive: Url,
    version: Url,
}

impl Prober {
    /// `timeout` bounds the connect and each whole request.
    pub fn new(server: &Url, timeout: Duration) -> Result<Self> {
        validate_server_url(server)?;
        let http = client_builder()
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()?;
        Ok(Self {
            http,
            alive: server_url(server, "alive")?,
            version: server_url(server, "api/version")?,
        })
    }

    /// Any 2xx from `/alive`. A refused status is an [`Error::Server`]; transport errors keep
    /// their [`Error::is_offline`] meaning and never carry the URL.
    pub async fn alive(&self) -> Result<()> {
        let response = self
            .http
            .get(self.alive.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Error::Server {
                status: status.as_u16(),
                message: format!("{status} from /alive"),
            })
        }
    }

    /// The server's release, or `None` when it does not say (older Vaultwarden, other servers).
    pub async fn version(&self) -> Option<String> {
        let mut response = self.http.get(self.version.clone()).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > MAX_VERSION_BODY {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        parse_version(&body)
    }
}

/// `server` joined with a relative `path`, keeping a path prefix such as `/vw`.
fn server_url(server: &Url, path: &str) -> Result<Url> {
    let mut base = server.clone();
    if !base.path().ends_with('/') {
        let prefixed = format!("{}/", base.path());
        base.set_path(&prefixed);
    }
    Ok(base.join(path)?)
}

/// Accepts only a short JSON string of printable characters, since it is shown verbatim.
fn parse_version(body: &[u8]) -> Option<String> {
    let version: String = serde_json::from_slice(body).ok()?;
    let version = version.trim();
    let printable = version.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    (!version.is_empty() && version.len() <= MAX_VERSION_LEN && printable)
        .then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_the_json_string_vaultwarden_sends() {
        // Body of `GET /api/version` on vaultwarden/server 1.37.5.
        assert_eq!(parse_version(br#""1.37.5""#).as_deref(), Some("1.37.5"));
        assert_eq!(parse_version(br#"" 1.37.5 ""#).as_deref(), Some("1.37.5"));
        assert_eq!(
            parse_version(br#""1.38 beta""#).as_deref(),
            Some("1.38 beta")
        );
    }

    #[test]
    fn other_bodies_give_no_version() {
        assert_eq!(parse_version(b"1.37.5"), None, "not JSON");
        assert_eq!(parse_version(br#"{"version":"1"}"#), None);
        assert_eq!(parse_version(br#""""#), None);
        assert_eq!(parse_version("\"1.0\u{7}\"".as_bytes()), None);
        assert_eq!(
            parse_version(br#""1.0\u0007""#),
            None,
            "escaped control character"
        );
        let long = format!("\"{}\"", "9".repeat(MAX_VERSION_LEN + 1));
        assert_eq!(parse_version(long.as_bytes()), None);
    }

    #[test]
    fn probe_urls_keep_a_path_prefix() {
        let plain = Url::parse("https://vault.example.com").unwrap();
        assert_eq!(
            server_url(&plain, "alive").unwrap().as_str(),
            "https://vault.example.com/alive"
        );
        let prefixed = Url::parse("https://host.example/vw").unwrap();
        assert_eq!(
            server_url(&prefixed, "alive").unwrap().as_str(),
            "https://host.example/vw/alive"
        );
        assert_eq!(
            server_url(&prefixed, "api/version").unwrap().as_str(),
            "https://host.example/vw/api/version"
        );
    }

    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn prober(server: &MockServer) -> Prober {
        let base = Url::parse(&server.uri()).unwrap();
        Prober::new(&base, Duration::from_secs(5)).unwrap()
    }

    async fn serve(server: &MockServer, route: &str, status: u16, body: Vec<u8>) {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn alive_accepts_2xx_and_reports_other_statuses() {
        let server = MockServer::start().await;
        serve(&server, "/alive", 200, Vec::new()).await;
        prober(&server).alive().await.unwrap();

        let broken = MockServer::start().await;
        serve(&broken, "/alive", 500, Vec::new()).await;
        let error = prober(&broken).alive().await.unwrap_err();
        assert!(
            matches!(error, Error::Server { status: 500, .. }),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn version_is_read_from_a_successful_json_string_reply() {
        let server = MockServer::start().await;
        serve(&server, "/api/version", 200, br#""1.37.5""#.to_vec()).await;
        assert_eq!(prober(&server).version().await.as_deref(), Some("1.37.5"));
    }

    #[tokio::test]
    async fn version_is_none_for_an_error_status_even_with_a_valid_body() {
        let server = MockServer::start().await;
        serve(&server, "/api/version", 404, br#""1.37.5""#.to_vec()).await;
        assert_eq!(prober(&server).version().await, None);
    }

    #[tokio::test]
    async fn version_body_is_capped_at_exactly_the_limit() {
        let padded = |len: usize| {
            let mut body = br#""1.37.5""#.to_vec();
            body.resize(len, b' ');
            body
        };
        let server = MockServer::start().await;
        serve(&server, "/api/version", 200, padded(MAX_VERSION_BODY)).await;
        assert_eq!(prober(&server).version().await.as_deref(), Some("1.37.5"));

        let over = MockServer::start().await;
        serve(&over, "/api/version", 200, padded(MAX_VERSION_BODY + 1)).await;
        assert_eq!(prober(&over).version().await, None);
    }
}
