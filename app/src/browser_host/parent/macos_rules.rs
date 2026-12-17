//! Which signed apps count as which browser on macOS: plain data and the requirement text, so the
//! table is tested on every target; `parent.rs` asks the Security framework.

use vk_ipc::browser::protocol::KnownBrowser;

use crate::cli::HostCaller;

/// A vendor's Developer ID team and the bundle identifiers of its release channels.
pub struct Signer {
    pub browser: KnownBrowser,
    pub team: &'static str,
    pub identifiers: &'static [&'static str],
}

/// Teams as read from each vendor's signed app or installer (BROWSERS.md section 14). A channel
/// is signed by its stable build's team; pure Chromium builds carry no vendor signature at all.
const CHROMIUM_SIGNERS: [Signer; 7] = [
    Signer {
        browser: KnownBrowser::Chrome,
        team: "EQHXZ8M8AV",
        identifiers: &[
            "com.google.Chrome",
            "com.google.Chrome.beta",
            "com.google.Chrome.dev",
            "com.google.Chrome.canary",
        ],
    },
    Signer {
        browser: KnownBrowser::Edge,
        team: "UBF8T346G9",
        identifiers: &[
            "com.microsoft.edgemac",
            "com.microsoft.edgemac.Beta",
            "com.microsoft.edgemac.Dev",
            "com.microsoft.edgemac.Canary",
        ],
    },
    Signer {
        browser: KnownBrowser::Brave,
        team: "KL8N8XSYF4",
        identifiers: &[
            "com.brave.Browser",
            "com.brave.Browser.beta",
            "com.brave.Browser.nightly",
        ],
    },
    Signer {
        browser: KnownBrowser::Vivaldi,
        team: "4XF3XNRN6Y",
        identifiers: &["com.vivaldi.Vivaldi"],
    },
    Signer {
        browser: KnownBrowser::Opera,
        team: "A2P9LX4JPN",
        identifiers: &["com.operasoftware.Opera", "com.operasoftware.OperaGX"],
    },
    Signer {
        browser: KnownBrowser::Arc,
        team: "S6N382Y83G",
        identifiers: &["company.thebrowser.Browser"],
    },
    Signer {
        browser: KnownBrowser::Helium,
        team: "S4Q33XPHB4",
        identifiers: &["net.imput.helium"],
    },
];

/// Firefox and the forks that ship a notarized Mac build (IceCat has none).
const FIREFOX_SIGNERS: [Signer; 5] = [
    Signer {
        browser: KnownBrowser::Firefox,
        team: "43AQ936H96",
        identifiers: &["org.mozilla.firefox"],
    },
    Signer {
        browser: KnownBrowser::LibreWolf,
        team: "2S5C46ZFKS",
        identifiers: &["net.librewolf.librewolf"],
    },
    Signer {
        browser: KnownBrowser::Waterfox,
        team: "PZWYM7N4GF",
        identifiers: &["net.waterfox.waterfox"],
    },
    Signer {
        browser: KnownBrowser::Zen,
        team: "9V5K9TP787",
        identifiers: &["app.zen-browser.zen"],
    },
    Signer {
        browser: KnownBrowser::Floorp,
        team: "DV2U35YBHT",
        identifiers: &["app.floorp.Floorp"],
    },
];

/// Only browsers of the caller's kind may vouch for it, so a Firefox cannot vouch for a Chromium
/// origin.
pub fn candidates(caller: &HostCaller) -> &'static [Signer] {
    match caller {
        HostCaller::Chromium { .. } => &CHROMIUM_SIGNERS,
        HostCaller::Firefox { .. } => &FIREFOX_SIGNERS,
    }
}

/// The code requirement a parent must satisfy: one of the identifiers, an Apple-issued
/// certificate chain and the vendor's team in the leaf.
pub fn requirement(signer: &Signer) -> String {
    let identifiers = signer
        .identifiers
        .iter()
        .map(|identifier| format!("identifier \"{identifier}\""))
        .collect::<Vec<_>>()
        .join(" or ");
    format!(
        "({identifiers}) and anchor apple generic and certificate leaf[subject.OU] = \"{}\"",
        signer.team
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn chromium() -> HostCaller {
        HostCaller::Chromium {
            origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
        }
    }

    fn firefox() -> HostCaller {
        HostCaller::Firefox {
            extension_id: "x@y".to_owned(),
        }
    }

    #[test]
    fn a_requirement_names_every_channel_and_pins_the_team() {
        let firefox = requirement(&FIREFOX_SIGNERS[0]);
        assert_eq!(
            firefox,
            "(identifier \"org.mozilla.firefox\") and anchor apple generic and certificate leaf[subject.OU] = \"43AQ936H96\""
        );
        let chrome = requirement(&CHROMIUM_SIGNERS[0]);
        assert!(chrome.starts_with(
            "(identifier \"com.google.Chrome\" or identifier \"com.google.Chrome.beta\" or "
        ));
        assert!(chrome.ends_with("leaf[subject.OU] = \"EQHXZ8M8AV\""));
        assert_eq!(
            requirement(&FIREFOX_SIGNERS[3]),
            "(identifier \"app.zen-browser.zen\") and anchor apple generic and certificate leaf[subject.OU] = \"9V5K9TP787\""
        );
    }

    #[test]
    fn each_kind_of_caller_gets_only_its_own_browsers() {
        let chromium: Vec<_> = candidates(&chromium()).iter().map(|s| s.browser).collect();
        assert_eq!(
            chromium,
            [
                KnownBrowser::Chrome,
                KnownBrowser::Edge,
                KnownBrowser::Brave,
                KnownBrowser::Vivaldi,
                KnownBrowser::Opera,
                KnownBrowser::Arc,
                KnownBrowser::Helium,
            ]
        );
        let firefox: Vec<_> = candidates(&firefox()).iter().map(|s| s.browser).collect();
        assert_eq!(
            firefox,
            [
                KnownBrowser::Firefox,
                KnownBrowser::LibreWolf,
                KnownBrowser::Waterfox,
                KnownBrowser::Zen,
                KnownBrowser::Floorp,
            ]
        );
    }

    #[test]
    fn teams_look_like_apple_team_ids_and_identifiers_are_unique() {
        let mut seen = HashSet::new();
        for signer in CHROMIUM_SIGNERS.iter().chain(&FIREFOX_SIGNERS) {
            assert_eq!(signer.team.len(), 10, "{}", signer.team);
            assert!(
                signer
                    .team
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            );
            for identifier in signer.identifiers {
                assert!(seen.insert(*identifier), "{identifier} listed twice");
            }
        }
    }
}
