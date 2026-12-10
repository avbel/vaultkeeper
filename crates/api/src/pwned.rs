//! Pwned Passwords range lookups (https://haveibeenpwned.com/API/v3#PwnedPasswords).
//!
//! Only the first five hex characters of a password's SHA-1 are sent; the caller compares the
//! returned suffixes itself. The client carries no token and no identifying header, and refuses
//! redirects, so nothing but that prefix reaches the service. Errors never contain the URL,
//! which holds the prefix.

use std::{collections::HashMap, time::Duration};

use reqwest::StatusCode;
use url::Url;

use crate::{Error, Result, http::client_builder};

pub const PWNED_BASE_URL: &str = "https://api.pwnedpasswords.com";
pub const PREFIX_LEN: usize = 5;
/// A padded range holds about a thousand 40-byte lines; this is a generous bound.
const MAX_BODY_BYTES: usize = 1 << 20;
const USER_AGENT: &str = "vaultkeeper";

#[derive(Clone)]
pub struct PwnedClient {
    http: reqwest::Client,
    base: Url,
}

impl PwnedClient {
    /// `timeout` bounds the connect and each whole request.
    pub fn new(base: Url, timeout: Duration) -> Result<Self> {
        if base.cannot_be_a_base() {
            return Err(url::ParseError::RelativeUrlWithCannotBeABaseBase.into());
        }
        let http = client_builder()
            .user_agent(USER_AGENT)
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()?;
        Ok(Self { http, base })
    }

    /// The suffix (35 uppercase hex characters) and breach count of every hash that starts with
    /// `prefix`. Padding rows, which the service marks with a count of 0, are dropped. A failed
    /// request, a non-200 status (429, 5xx) and an oversized body are errors the caller treats as
    /// "not checked".
    pub async fn range(&self, prefix: &str) -> Result<HashMap<String, u32>> {
        let url = range_url(&self.base, prefix)?;
        let mut response = self
            .http
            .get(url)
            .header("Add-Padding", "true")
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(Error::Server {
                status: status.as_u16(),
                message: format!("{status} from the breach lookup"),
            });
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(Error::Server {
                    status: status.as_u16(),
                    message: "oversized reply from the breach lookup".to_owned(),
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(parse_range(&String::from_utf8_lossy(&body)))
    }
}

fn range_url(base: &Url, prefix: &str) -> Result<Url> {
    let valid = prefix.len() == PREFIX_LEN
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte));
    if !valid {
        return Err(Error::InvalidServerUrl(
            "a range prefix is five uppercase hex characters",
        ));
    }
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| url::ParseError::RelativeUrlWithCannotBeABaseBase)?
        .pop_if_empty()
        .extend(["range", prefix]);
    Ok(url)
}

fn parse_range(body: &str) -> HashMap<String, u32> {
    body.lines()
        .filter_map(|line| {
            let (suffix, count) = line.trim().split_once(':')?;
            let count: u32 = count.trim().parse().ok()?;
            (count > 0).then(|| (suffix.to_ascii_uppercase(), count))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;

    // https://haveibeenpwned.com/API/v3#PwnedPasswords: SHA-1("password").
    const PREFIX: &str = "5BAA6";
    const SUFFIX: &str = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    fn client(server: &MockServer) -> PwnedClient {
        let base = Url::parse(&server.uri()).expect("url");
        PwnedClient::new(base, Duration::from_secs(5)).expect("client")
    }

    #[tokio::test]
    async fn finds_the_suffix_and_ignores_padding_rows() {
        let server = MockServer::start().await;
        let body = format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{SUFFIX}:3861493\r\n\
             00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n"
        );
        Mock::given(method("GET"))
            .and(path("/range/5BAA6"))
            .and(header("Add-Padding", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        let range = client(&server).range(PREFIX).await.expect("range");
        assert_eq!(range.get(SUFFIX), Some(&3_861_493));
        assert_eq!(range.len(), 2, "the zero-count padding row is dropped");
        assert!(!range.contains_key("00D4F6E8FA6EECAD2A3AA415EEC418D38EC"));

        let requests = server.received_requests().await.expect("recorded");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.path(), "/range/5BAA6");
        assert_eq!(requests[0].url.query(), None);
        assert_eq!(requests[0].body, Vec::<u8>::new());
        assert!(requests[0].headers.get("authorization").is_none());
        assert!(requests[0].headers.get("cookie").is_none());
        let agent = requests[0].headers.get("user-agent").expect("user agent");
        assert_eq!(agent.to_str().expect("text"), "vaultkeeper");
    }

    #[tokio::test]
    async fn throttling_and_server_errors_are_errors() {
        let server = MockServer::start().await;
        for (prefix, status) in [("00000", 429), ("00001", 503), ("00002", 500)] {
            Mock::given(method("GET"))
                .and(path(format!("/range/{prefix}")))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let error = client(&server)
                .range(prefix)
                .await
                .expect_err("not checked");
            assert!(matches!(&error, Error::Server { status: s, .. } if *s == status));
            assert!(!error.to_string().contains(prefix), "{error}");
        }
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/range/AAAAA"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/elsewhere"))
            .mount(&server)
            .await;
        assert!(client(&server).range("AAAAA").await.is_err());
        assert_eq!(server.received_requests().await.expect("recorded").len(), 1);
    }

    #[tokio::test]
    async fn a_network_failure_does_not_leak_the_prefix() {
        let base = Url::parse("http://127.0.0.1:1").expect("url");
        let client = PwnedClient::new(base, Duration::from_secs(2)).expect("client");
        let error = client.range("ABCDE").await.expect_err("refused");
        assert!(!error.to_string().contains("ABCDE"), "{error}");
    }

    #[test]
    fn only_five_uppercase_hex_characters_make_a_url() {
        let base = Url::parse("https://example.test/pwn/").expect("url");
        assert_eq!(
            range_url(&base, "5BAA6").expect("url").as_str(),
            "https://example.test/pwn/range/5BAA6"
        );
        for bad in ["", "5BAA", "5BAA66", "5baa6", "5BAAG", "../ab", "5BA/6"] {
            assert!(range_url(&base, bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_body_of_exactly_the_cap_is_parsed_and_one_more_byte_is_an_error() {
        let line = format!("{SUFFIX}:7\n");
        let filler = |len: usize| {
            let mut body = line.clone().into_bytes();
            body.resize(len, b'\n');
            body
        };
        let server = MockServer::start().await;
        for (prefix, len) in [("AAAAA", MAX_BODY_BYTES), ("BBBBB", MAX_BODY_BYTES + 1)] {
            Mock::given(method("GET"))
                .and(path(format!("/range/{prefix}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(filler(len)))
                .mount(&server)
                .await;
        }
        let at = client(&server).range("AAAAA").await.expect("range");
        assert_eq!(at.get(SUFFIX), Some(&7));

        let error = client(&server).range("BBBBB").await.expect_err("too big");
        assert!(
            matches!(&error, Error::Server { status: 200, .. }),
            "{error:?}"
        );
    }
}
