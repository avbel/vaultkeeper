//! Messages exchanged with browser native hosts and extensions.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const PROTOCOL_VERSION: u32 = 1;

/// The version of the extension requests (`hello.protocol`), which is not the host hop's
/// [`PROTOCOL_VERSION`]. 2 added `fill.auto`: an older daemon would ignore the flag and show the
/// picker on page load, so the two sides must not talk across versions.
pub const EXTENSION_PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostHello {
    pub protocol: u32,
    pub caller: Caller,
    pub parent: ParentInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Caller {
    Chromium {
        origin: String,
    },
    Firefox {
        extension_id: String,
    },
    /// The app extension inside our own bundle. Only the listener that pins its code accepts it.
    Safari,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParentInfo {
    pub pid: i32,
    pub executable: String,
    pub browser: Option<KnownBrowser>,
}

/// A browser as the daemon knows it. Every variant but the two unverified ones is proven by the
/// host's check of its parent process (code signature or install path); the host never sends
/// those, it sends no browser at all. Stored in the pairing file, so names never change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownBrowser {
    Chrome,
    Edge,
    Firefox,
    Brave,
    Vivaldi,
    Opera,
    Arc,
    Helium,
    Chromium,
    /// A Chromium-based browser whose process could not be verified, admitted only while the user
    /// allows unverified browsers.
    UnverifiedChromium,
    #[serde(rename = "librewolf")]
    LibreWolf,
    Waterfox,
    Zen,
    Floorp,
    #[serde(rename = "icecat")]
    IceCat,
    /// A Firefox-based browser whose process could not be verified, admitted only while the user
    /// allows unverified browsers.
    UnverifiedFirefox,
    Safari,
}

/// The one browser name that is not a brand, so the screen translates it.
pub const UNVERIFIED_BROWSER: &str = "Unverified browser";

impl KnownBrowser {
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome => "Google Chrome",
            Self::Edge => "Microsoft Edge",
            Self::Firefox => "Firefox",
            Self::Brave => "Brave",
            Self::Vivaldi => "Vivaldi",
            Self::Opera => "Opera",
            Self::Arc => "Arc",
            Self::Helium => "Helium",
            Self::Chromium => "Chromium",
            Self::LibreWolf => "LibreWolf",
            Self::Waterfox => "Waterfox",
            Self::Zen => "Zen Browser",
            Self::Floorp => "Floorp",
            Self::IceCat => "GNU IceCat",
            Self::Safari => "Safari",
            Self::UnverifiedChromium | Self::UnverifiedFirefox => UNVERIFIED_BROWSER,
        }
    }

    #[must_use]
    pub const fn is_verified(self) -> bool {
        !matches!(self, Self::UnverifiedChromium | Self::UnverifiedFirefox)
    }

    /// Firefox and its forks, which install the extension from Firefox Add-ons (or the signed
    /// xpi) and call the host as Firefox.
    #[must_use]
    pub const fn is_gecko(self) -> bool {
        matches!(
            self,
            Self::Firefox
                | Self::LibreWolf
                | Self::Waterfox
                | Self::Zen
                | Self::Floorp
                | Self::IceCat
                | Self::UnverifiedFirefox
        )
    }

    /// Every Chromium-based browser installs the extension from the Chrome Web Store (or its zip),
    /// so it calls the host as Chromium; every Firefox-based one calls it as Firefox.
    #[must_use]
    pub const fn serves(self, caller: &Caller) -> bool {
        match caller {
            Caller::Chromium { .. } => !self.is_gecko() && !matches!(self, Self::Safari),
            Caller::Firefox { .. } => self.is_gecko(),
            Caller::Safari => matches!(self, Self::Safari),
        }
    }

    /// The identity of a caller whose parent could not be verified; Safari is verified or refused.
    #[must_use]
    pub const fn unverified(caller: &Caller) -> Option<Self> {
        match caller {
            Caller::Chromium { .. } => Some(Self::UnverifiedChromium),
            Caller::Firefox { .. } => Some(Self::UnverifiedFirefox),
            Caller::Safari => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HostWelcome {
    Refused { ok: bool, reason: Refusal },
    Welcome { ok: bool },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    Disabled,
    Version,
    UnverifiedParent,
    Busy,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Hello {
        id: u64,
        protocol: u32,
        extension_version: String,
        public_key: String,
    },
    Prove {
        id: u64,
        signature: String,
    },
    Status {
        id: u64,
    },
    Fill {
        id: u64,
        origin: String,
        path: String,
        choose: bool,
        fields: FillFields,
        /// A fill the extension started on page load. The daemon answers it only from what is
        /// already remembered, without any window, and says `no_auto` otherwise.
        #[serde(default)]
        auto: bool,
    },
    /// Explicit user-confirmed bank card fill. Never automatic, never remembered.
    FillCard {
        id: u64,
        origin: String,
        path: String,
        fields: CardFillFields,
    },
    SaveCandidate {
        id: u64,
        origin: String,
        path: String,
        username: String,
        password: Zeroizing<String>,
        kind: SaveKind,
        /// The form also had a field for the current password: a change, not a sign-up.
        #[serde(default)]
        has_current: bool,
    },
    /// A trusted click on a new-password field asks for a password from the user's generator.
    GeneratePassword {
        id: u64,
        origin: String,
        path: String,
        #[serde(default)]
        limits: FieldLimits,
    },
    Unlock {
        id: u64,
    },
    OpenApp {
        id: u64,
        view: AppView,
    },
    /// `navigator.credentials.create` of a page; `options` is its `publicKey` in JSON form.
    PasskeyCreate {
        id: u64,
        origin: String,
        options: serde_json::Value,
    },
    /// `navigator.credentials.get` of a page; `options` is its `publicKey` in JSON form.
    PasskeyGet {
        id: u64,
        origin: String,
        options: serde_json::Value,
    },
    /// The page gave up: ends this connection's passkey request for `origin`, if one runs.
    PasskeyCancel {
        id: u64,
        origin: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FillFields {
    pub username: bool,
    pub password: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct CardFillFields {
    #[serde(default)]
    pub cardholder_name: bool,
    #[serde(default)]
    pub number: bool,
    #[serde(default)]
    pub exp_month: bool,
    #[serde(default)]
    pub exp_year: bool,
    #[serde(default)]
    pub code: bool,
}

/// The `minlength` and `maxlength` of the page's new-password field, when it sets them.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct FieldLimits {
    pub min_length: Option<u16>,
    pub max_length: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveKind {
    Login,
    Change,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppView {
    Manager,
    Settings,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub enum Response<T> {
    Success { id: u64, ok: bool, result: T },
    Failure { id: u64, ok: bool, error: ErrorCode },
}

/// A passkey answer: `RegistrationResponseJSON` or `AuthenticationResponseJSON`.
#[derive(Serialize, Deserialize)]
pub struct PasskeyResult {
    pub credential: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
pub struct GeneratedPassword {
    pub password: Zeroizing<String>,
}

#[derive(Serialize, Deserialize)]
pub struct FillResult {
    pub username: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
}

#[derive(Serialize, Deserialize)]
pub struct CardFillResult {
    pub cardholder_name: Option<String>,
    pub number: Option<Zeroizing<String>>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UnknownType,
    Unpaired,
    Denied,
    Cancelled,
    Timeout,
    Locked,
    LoggedOut,
    NoLogin,
    Busy,
    RateLimited,
    InsecurePage,
    Offline,
    Internal,
    /// Not a request for the vault: the browser's own WebAuthn should answer it.
    Fallback,
    /// WebAuthn `NotAllowedError`: the user declined.
    NotAllowed,
    /// WebAuthn `InvalidStateError`: the vault already holds a passkey the site excluded.
    InvalidState,
    /// An automatic fill that is not allowed or has nothing to fill. Not a failure to show.
    NoAuto,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    State { state: State, theme: Theme },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Unlocked,
    Locked,
    LoggedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Light,
    Dark,
    System,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chromium() -> Caller {
        Caller::Chromium {
            origin: "chrome-extension://abc/".to_owned(),
        }
    }

    fn firefox() -> Caller {
        Caller::Firefox {
            extension_id: "vaultkeeper@example".to_owned(),
        }
    }

    const CHROMIUM_FAMILY: [KnownBrowser; 9] = [
        KnownBrowser::Chrome,
        KnownBrowser::Edge,
        KnownBrowser::Brave,
        KnownBrowser::Vivaldi,
        KnownBrowser::Opera,
        KnownBrowser::Arc,
        KnownBrowser::Helium,
        KnownBrowser::Chromium,
        KnownBrowser::UnverifiedChromium,
    ];

    const FIREFOX_FAMILY: [KnownBrowser; 7] = [
        KnownBrowser::Firefox,
        KnownBrowser::LibreWolf,
        KnownBrowser::Waterfox,
        KnownBrowser::Zen,
        KnownBrowser::Floorp,
        KnownBrowser::IceCat,
        KnownBrowser::UnverifiedFirefox,
    ];

    #[test]
    fn browsers_are_named_as_their_vendors_do() {
        assert_eq!(KnownBrowser::Chrome.display_name(), "Google Chrome");
        assert_eq!(KnownBrowser::Edge.display_name(), "Microsoft Edge");
        assert_eq!(KnownBrowser::Firefox.display_name(), "Firefox");
        assert_eq!(KnownBrowser::Helium.display_name(), "Helium");
        assert_eq!(KnownBrowser::LibreWolf.display_name(), "LibreWolf");
        assert_eq!(KnownBrowser::Zen.display_name(), "Zen Browser");
        assert_eq!(KnownBrowser::IceCat.display_name(), "GNU IceCat");
        for unverified in [
            KnownBrowser::UnverifiedChromium,
            KnownBrowser::UnverifiedFirefox,
        ] {
            assert_eq!(unverified.display_name(), "Unverified browser");
        }
    }

    #[test]
    fn a_browser_serves_only_the_extension_family_it_runs() {
        for browser in CHROMIUM_FAMILY {
            assert!(browser.serves(&chromium()), "{browser:?}");
            assert!(!browser.serves(&firefox()), "{browser:?}");
        }
        for browser in FIREFOX_FAMILY {
            assert!(browser.serves(&firefox()), "{browser:?}");
            assert!(!browser.serves(&chromium()), "{browser:?}");
        }
    }

    #[test]
    fn only_the_unverified_identities_are_unverified() {
        for browser in CHROMIUM_FAMILY.into_iter().chain(FIREFOX_FAMILY) {
            assert_eq!(
                browser.is_verified(),
                !matches!(
                    browser,
                    KnownBrowser::UnverifiedChromium | KnownBrowser::UnverifiedFirefox
                ),
                "{browser:?}"
            );
        }
    }

    #[test]
    fn an_unverified_caller_gets_the_unverified_identity_of_its_family() {
        assert_eq!(
            KnownBrowser::unverified(&chromium()),
            Some(KnownBrowser::UnverifiedChromium)
        );
        assert_eq!(
            KnownBrowser::unverified(&firefox()),
            Some(KnownBrowser::UnverifiedFirefox)
        );
        assert_eq!(KnownBrowser::unverified(&Caller::Safari), None);
    }

    #[test]
    fn safari_serves_only_its_own_extension() {
        assert!(KnownBrowser::Safari.serves(&Caller::Safari));
        assert!(!KnownBrowser::Safari.serves(&chromium()));
        assert!(!KnownBrowser::Safari.serves(&firefox()));
        for browser in CHROMIUM_FAMILY.into_iter().chain(FIREFOX_FAMILY) {
            assert!(!browser.serves(&Caller::Safari), "{browser:?}");
        }
        assert_eq!(
            serde_json::to_value(KnownBrowser::Safari).expect("name"),
            "safari"
        );
    }

    /// The pairing file stores these names; renaming one would orphan existing pairings.
    #[test]
    fn stored_names_are_stable() {
        let names: Vec<String> = CHROMIUM_FAMILY
            .into_iter()
            .chain(FIREFOX_FAMILY)
            .map(|browser| {
                serde_json::to_value(browser)
                    .expect("name")
                    .as_str()
                    .expect("string")
                    .to_owned()
            })
            .collect();
        assert_eq!(
            names,
            [
                "chrome",
                "edge",
                "brave",
                "vivaldi",
                "opera",
                "arc",
                "helium",
                "chromium",
                "unverified_chromium",
                "firefox",
                "librewolf",
                "waterfox",
                "zen",
                "floorp",
                "icecat",
                "unverified_firefox"
            ]
        );
    }
}
