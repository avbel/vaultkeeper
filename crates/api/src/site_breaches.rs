//! The public list of breached sites (https://haveibeenpwned.com/API/v3#AllBreaches).
//!
//! The whole list is fetched, never filtered by domain, so the request says nothing about the
//! vault: no query, no body, no token, no identifying header, and redirects are refused.

use std::time::Duration;

use serde::Deserialize;
use url::Url;

use crate::{
    Result,
    http::{client_builder, read_capped},
    pwned::USER_AGENT,
};

pub const SITE_BREACHES_BASE_URL: &str = "https://haveibeenpwned.com/api/v3";
/// The list held about 1,000 breaches of 1 to 3 KB each in 2026; room to grow eightfold.
const MAX_BODY_BYTES: usize = 16 << 20;

/// One breach as the service describes it. Fields the report does not use are not read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct SiteBreach {
    pub name: String,
    pub title: String,
    pub domain: String,
    /// `YYYY-MM-DD`, when the breach happened (not when the service learned of it).
    pub breach_date: String,
    pub data_classes: Vec<String>,
    pub is_fabricated: bool,
    pub is_spam_list: bool,
    pub is_malware: bool,
    pub is_stealer_log: bool,
}

#[derive(Clone)]
pub struct SiteBreachClient {
    http: reqwest::Client,
    base: Url,
}

impl SiteBreachClient {
    /// `timeout` bounds the connect and the whole request.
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

    pub async fn list(&self) -> Result<Vec<SiteBreach>> {
        let response = self
            .http
            .get(breaches_url(&self.base)?)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let body = read_capped(response, MAX_BODY_BYTES, "the breached sites list").await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

fn breaches_url(base: &Url) -> Result<Url> {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| url::ParseError::RelativeUrlWithCannotBeABaseBase)?
        .pop_if_empty()
        .push("breaches");
    Ok(url)
}

#[cfg(test)]
mod tests {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::*;
    use crate::Error;

    // The documented sample of https://haveibeenpwned.com/API/v3#AllBreaches, trimmed.
    const ADOBE: &str = r#"[{
        "Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
        "BreachDate": "2013-10-04", "AddedDate": "2013-12-04T00:00:00Z",
        "PwnCount": 152445165, "Description": "In October 2013…",
        "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
        "IsVerified": true, "IsFabricated": false, "IsSensitive": false, "IsRetired": false,
        "IsSpamList": false, "IsMalware": false, "IsStealerLog": false,
        "IsSubscriptionFree": false
    }, {"Name": "Sparse"}]"#;

    fn client(server: &MockServer) -> SiteBreachClient {
        let base = Url::parse(&format!("{}/api/v3", server.uri())).expect("url");
        SiteBreachClient::new(base, Duration::from_secs(5)).expect("client")
    }

    #[tokio::test]
    async fn lists_breaches_with_a_bare_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v3/breaches"))
            .respond_with(ResponseTemplate::new(200).set_body_string(ADOBE))
            .expect(1)
            .mount(&server)
            .await;
        let breaches = client(&server).list().await.expect("list");
        assert_eq!(
            breaches[0],
            SiteBreach {
                name: "Adobe".into(),
                title: "Adobe".into(),
                domain: "adobe.com".into(),
                breach_date: "2013-10-04".into(),
                data_classes: vec![
                    "Email addresses".into(),
                    "Password hints".into(),
                    "Passwords".into(),
                    "Usernames".into(),
                ],
                ..SiteBreach::default()
            }
        );
        assert_eq!(
            breaches[1].name, "Sparse",
            "missing fields take their defaults"
        );

        let requests = server.received_requests().await.expect("recorded");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.query(), None);
        assert_eq!(requests[0].body, Vec::<u8>::new());
        assert!(requests[0].headers.get("authorization").is_none());
        assert!(requests[0].headers.get("cookie").is_none());
        let agent = requests[0].headers.get("user-agent").expect("user agent");
        assert_eq!(agent.to_str().expect("text"), "vaultkeeper");
    }

    #[tokio::test]
    async fn every_flag_is_read() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"[{"IsFabricated": true, "IsSpamList": true, "IsMalware": true,
                     "IsStealerLog": true}]"#,
            ))
            .mount(&server)
            .await;
        let breach = &client(&server).list().await.expect("list")[0];
        assert!(breach.is_fabricated && breach.is_spam_list);
        assert!(breach.is_malware && breach.is_stealer_log);
    }

    #[tokio::test]
    async fn errors_redirects_and_bad_json_fail() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/elsewhere"))
            .mount(&server)
            .await;
        assert!(matches!(
            client(&server).list().await,
            Err(Error::Server { status: 302, .. })
        ));
        assert_eq!(server.received_requests().await.expect("recorded").len(), 1);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{not json"))
            .mount(&server)
            .await;
        assert!(client(&server).list().await.is_err());
    }

    #[tokio::test]
    async fn a_body_past_the_cap_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_BODY_BYTES + 1]))
            .mount(&server)
            .await;
        assert!(matches!(
            client(&server).list().await,
            Err(Error::Server { status: 200, .. })
        ));
    }

    #[test]
    fn the_path_is_appended_to_the_base() {
        for base in [
            "https://example.test/api/v3",
            "https://example.test/api/v3/?q=1",
        ] {
            let url = breaches_url(&Url::parse(base).expect("url")).expect("url");
            assert_eq!(url.as_str(), "https://example.test/api/v3/breaches");
        }
    }
}
