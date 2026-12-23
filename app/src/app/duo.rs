//! The Duo providers of the login window's two-step page (Duo, provider 2, and organization Duo,
//! provider 6), through Duo's Universal Prompt.
//!
//! Duo sends the browser back to the web vault's `duo-redirect-connector.html?client=desktop`,
//! which hands `code` and `state` to `bitwarden://duo-callback`: the Bitwarden desktop app's
//! scheme, not ours. So the user pastes the address the browser ended on, and the answer is
//! `code|state`. Vaultwarden deletes a prompt's state once an answer for it is checked, so
//! "Open Duo" always logs in again without an answer first, for a fresh prompt.

use crate::ui::LoginWindow;
use url::Url;
use vk_vault::{DuoPrompt, TwoFactorProvider, VaultService};

use super::App;

impl<S: VaultService> App<S> {
    /// "Open Duo in your browser": a fresh prompt, then the browser.
    pub(super) fn open_duo(&self) {
        if let Some(login) = self.login.borrow_mut().as_mut() {
            login.open_duo_on_next_round = true;
        }
        self.run_login(None, None);
    }

    /// A two-step round arrived; opens the selected Duo provider's prompt when one was asked for.
    pub(super) fn duo_round_received(&self) {
        let (asked, auth_url) = {
            let mut guard = self.login.borrow_mut();
            let Some(login) = guard.as_mut() else {
                return;
            };
            let asked = std::mem::take(&mut login.open_duo_on_next_round);
            let selected = usize::try_from(login.window.get_provider_index())
                .ok()
                .and_then(|index| login.providers.get(index).copied());
            let auth_url = selected.and_then(|provider| prompt_url(&login.duo, provider));
            (asked, auth_url)
        };
        if !asked {
            return;
        }
        let Some(window) = self.login_window() else {
            return;
        };
        let Some(auth_url) = auth_url else {
            self.show_text(
                &window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-duo-no-prompt"),
            );
            return;
        };
        if let Err(error) = self.hooks.opener.open(auth_url.as_str()) {
            tracing::warn!(%error, "cannot open the Duo prompt");
            self.show_text(
                &window,
                LoginWindow::get_error_text,
                LoginWindow::set_error_text,
                vk_i18n::msg("auth-duo-no-browser"),
            );
        }
    }
}

pub(super) const fn is_duo(provider: TwoFactorProvider) -> bool {
    matches!(
        provider,
        TwoFactorProvider::Duo | TwoFactorProvider::OrganizationDuo
    )
}

/// The prompt of `provider`, when the server sent one that passes [`checked_auth_url`].
pub(super) fn prompt_url(prompts: &[DuoPrompt], provider: TwoFactorProvider) -> Option<Url> {
    prompts
        .iter()
        .find(|prompt| prompt.provider == provider)
        .and_then(|prompt| checked_auth_url(&prompt.auth_url))
}

/// The web vault's own check before it sends a browser to Duo (`redirectToDuoFrameless` in
/// apps/web/src/connectors/duo-redirect.ts): Duo's authorize endpoint over https and nothing else,
/// so a server cannot have Vaultkeeper open an arbitrary page.
fn checked_auth_url(text: &str) -> Option<Url> {
    let url = Url::parse(text).ok()?;
    let host = url.host_str()?;
    let duo_host = host
        .strip_prefix("api-")
        .and_then(|rest| {
            rest.strip_suffix(".duosecurity.com")
                .or_else(|| rest.strip_suffix(".duofederal.com"))
        })
        .is_some_and(|id| !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()));
    let accepted = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.path() == "/oauth/v1/authorize"
        && duo_host;
    accepted.then_some(url)
}

/// The `code|state` answer from what the user pasted: the connector page's address, the
/// `bitwarden://duo-callback` address some browsers show instead, or the answer itself.
pub(super) fn answer_token(pasted: &str) -> Option<String> {
    let pasted = pasted.trim();
    let (code, state) = if let Ok(url) = Url::parse(pasted) {
        let value = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        (value("code")?, value("state")?)
    } else {
        let (code, state) = pasted.split_once('|')?;
        (code.to_owned(), state.to_owned())
    };
    let usable =
        |part: &str| !part.is_empty() && !part.contains('|') && !part.contains(char::is_whitespace);
    (usable(&code) && usable(&state)).then(|| format!("{code}|{state}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duo_authorize_urls_are_accepted() {
        for url in [
            "https://api-1a2b3c4d.duosecurity.com/oauth/v1/authorize?response_type=code&client_id=DI&request=eyJ",
            "https://api-9f.duofederal.com/oauth/v1/authorize?request=x",
            "https://api-abc.duosecurity.com:443/oauth/v1/authorize",
        ] {
            assert!(checked_auth_url(url).is_some(), "{url}");
        }
    }

    #[test]
    fn other_urls_are_refused() {
        for url in [
            "http://api-1a2b.duosecurity.com/oauth/v1/authorize",
            "https://api-1a2b.duosecurity.com:8443/oauth/v1/authorize",
            "https://user:pw@api-1a2b.duosecurity.com/oauth/v1/authorize",
            "https://api-1a2b.duosecurity.com/oauth/v1/token",
            "https://api-.duosecurity.com/oauth/v1/authorize",
            "https://api-1a2b.duosecurity.com.evil.example/oauth/v1/authorize",
            "https://evil.example/api-1a2b.duosecurity.com/oauth/v1/authorize",
            "https://xapi-1a2b.duosecurity.com/oauth/v1/authorize",
            "https://api-1a-2b.duosecurity.com/oauth/v1/authorize",
            "javascript:alert(1)",
            "",
        ] {
            assert!(checked_auth_url(url).is_none(), "{url}");
        }
    }

    #[test]
    fn prompt_url_takes_the_selected_providers_prompt() {
        let prompts = [
            DuoPrompt {
                provider: TwoFactorProvider::Duo,
                auth_url: "https://api-1.duosecurity.com/oauth/v1/authorize?request=user"
                    .to_owned(),
            },
            DuoPrompt {
                provider: TwoFactorProvider::OrganizationDuo,
                auth_url: "https://api-2.duosecurity.com/oauth/v1/authorize?request=org".to_owned(),
            },
        ];
        assert_eq!(
            prompt_url(&prompts, TwoFactorProvider::OrganizationDuo).map(String::from),
            Some("https://api-2.duosecurity.com/oauth/v1/authorize?request=org".to_owned())
        );
        assert_eq!(
            prompt_url(&prompts[..1], TwoFactorProvider::OrganizationDuo),
            None
        );
    }

    #[test]
    fn the_connector_address_gives_code_and_state() {
        assert_eq!(
            answer_token(
                " https://vault.example.com/duo-redirect-connector.html?client=desktop&code=c0de&state=St4te \n"
            )
            .as_deref(),
            Some("c0de|St4te")
        );
        assert_eq!(
            answer_token("bitwarden://duo-callback?code=c%30de&state=St4te").as_deref(),
            Some("c0de|St4te")
        );
        assert_eq!(answer_token("c0de|St4te").as_deref(), Some("c0de|St4te"));
    }

    #[test]
    fn incomplete_or_ambiguous_pastes_give_nothing() {
        for pasted in [
            "",
            "123456",
            "https://vault.example.com/duo-redirect-connector.html?client=desktop&code=c0de",
            "https://vault.example.com/duo-redirect-connector.html?client=desktop&state=s",
            "https://vault.example.com/duo-redirect-connector.html?code=&state=s",
            "https://vault.example.com/duo-redirect-connector.html?code=a%7Cb&state=s",
            "a|b|c",
            "|state",
            "code|",
            "co de|state",
        ] {
            assert_eq!(answer_token(pasted), None, "{pasted}");
        }
    }
}
