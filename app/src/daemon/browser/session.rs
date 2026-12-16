//! Per-connection challenge and pairing state.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use vk_ipc::browser::protocol::{EXTENSION_PROTOCOL_VERSION, ErrorCode, KnownBrowser};

use super::pairing::{Pairing, PairingStore, fingerprint, public_key, verify};

enum State {
    New,
    Challenged {
        key: [u8; 65],
        challenge: [u8; 32],
        known: bool,
    },
    Pending {
        key: [u8; 65],
    },
    Paired {
        key: [u8; 65],
    },
    Denied,
}

pub struct PairingSession {
    caller: String,
    /// The connection's identity, which decides whether a stored key may be used from it.
    browser: KnownBrowser,
    state: State,
}

pub struct Challenge {
    pub challenge: String,
    pub known: bool,
}

pub enum Proof {
    Paired,
    ApprovalRequired { fingerprint: String },
}

impl PairingSession {
    #[must_use]
    pub fn new(caller: String, browser: KnownBrowser) -> Self {
        Self {
            caller,
            browser,
            state: State::New,
        }
    }

    pub fn hello(
        &mut self,
        protocol: u32,
        encoded_key: &str,
        store: &PairingStore,
    ) -> Result<Challenge, ErrorCode> {
        if !matches!(self.state, State::New) {
            return Err(ErrorCode::Denied);
        }
        if protocol != EXTENSION_PROTOCOL_VERSION {
            return Err(ErrorCode::BadRequest);
        }
        let key = public_key(encoded_key).map_err(|_| ErrorCode::BadRequest)?;
        let known = match store.pairing(&key, &self.caller, self.browser) {
            Pairing::Known => true,
            Pairing::Unknown => false,
            // No pair prompt either: approving it would hand a verified pairing to a process
            // that could not prove what it is.
            Pairing::Refused => {
                self.state = State::Denied;
                return Err(ErrorCode::Denied);
            }
        };
        let challenge = rand::random::<[u8; 32]>();
        self.state = State::Challenged {
            key,
            challenge,
            known,
        };
        Ok(Challenge {
            challenge: STANDARD.encode(challenge),
            known,
        })
    }

    pub fn prove(&mut self, signature: &str, store: &PairingStore) -> Result<Proof, ErrorCode> {
        if !matches!(self.state, State::Challenged { .. }) {
            return Err(ErrorCode::Unpaired);
        }
        let State::Challenged {
            key,
            challenge,
            known,
        } = std::mem::replace(&mut self.state, State::Denied)
        else {
            return Err(ErrorCode::Unpaired);
        };
        if !verify(&key, &challenge, &self.caller, signature) {
            return Err(ErrorCode::Denied);
        }
        match store.pairing(&key, &self.caller, self.browser) {
            Pairing::Known if known => {
                self.state = State::Paired { key };
                Ok(Proof::Paired)
            }
            Pairing::Refused => Err(ErrorCode::Denied),
            Pairing::Known | Pairing::Unknown => {
                self.state = State::Pending { key };
                Ok(Proof::ApprovalRequired {
                    fingerprint: fingerprint(&key),
                })
            }
        }
    }

    /// Approval becomes effective only after the caller has persisted the pairing.
    #[must_use]
    pub fn pending_key(&self) -> Option<&[u8; 65]> {
        match &self.state {
            State::Pending { key } => Some(key),
            _ => None,
        }
    }

    pub fn finish_pairing(&mut self, persisted: bool) -> Result<(), ErrorCode> {
        let State::Pending { key } = std::mem::replace(&mut self.state, State::Denied) else {
            return Err(ErrorCode::Unpaired);
        };
        if !persisted {
            return Err(ErrorCode::Denied);
        }
        self.state = State::Paired { key };
        Ok(())
    }

    #[must_use]
    pub fn paired_key(&self) -> Option<&[u8; 65]> {
        match &self.state {
            State::Paired { key } => Some(key),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
    use vk_ipc::browser::protocol::KnownBrowser;

    fn sign(key: &SigningKey, challenge: &str, caller: &str) -> String {
        let challenge = STANDARD.decode(challenge).expect("challenge");
        let mut message = b"vaultkeeper-browser-v1\0".to_vec();
        message.extend_from_slice(&challenge);
        message.extend_from_slice(caller.as_bytes());
        let signature: Signature = key.sign(&message);
        STANDARD.encode(signature.to_bytes())
    }

    #[test]
    fn unknown_requires_persisted_approval_and_known_key_proves_silently() {
        let dir = tempfile::tempdir().expect("dir");
        let mut store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        let caller = "extension";
        let mut session = PairingSession::new(caller.into(), KnownBrowser::Firefox);
        assert!(matches!(
            session.prove("too early", &store),
            Err(ErrorCode::Unpaired)
        ));
        assert!(session.paired_key().is_none());
        let challenge = session.hello(2, &encoded, &store).expect("hello");
        assert!(!challenge.known);
        assert!(matches!(
            session.prove(&sign(&key, &challenge.challenge, caller), &store),
            Ok(Proof::ApprovalRequired { .. })
        ));
        assert!(session.paired_key().is_none());
        assert!(session.pending_key().is_some());
        let pending = *session.pending_key().expect("pending key");
        store
            .approve(&pending, KnownBrowser::Firefox, caller, 1)
            .expect("persist");
        session.finish_pairing(true).expect("approve");
        assert!(session.paired_key().is_some());
        let mut next = PairingSession::new(caller.into(), KnownBrowser::Firefox);
        let challenge = next.hello(2, &encoded, &store).expect("hello");
        assert!(challenge.known);
        assert!(matches!(
            next.prove(&sign(&key, &challenge.challenge, caller), &store),
            Ok(Proof::Paired)
        ));
    }

    #[test]
    fn revocation_between_hello_and_prove_requires_new_approval() {
        let dir = tempfile::tempdir().expect("dir");
        let mut store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        let bytes = public_key(&encoded).expect("public key");
        store
            .approve(&bytes, KnownBrowser::Firefox, "extension", 1)
            .expect("approve");
        let mut session = PairingSession::new("extension".into(), KnownBrowser::Firefox);
        let challenge = session.hello(2, &encoded, &store).expect("hello");
        assert!(challenge.known);
        store.paired.clear();
        assert!(matches!(
            session.prove(&sign(&key, &challenge.challenge, "extension"), &store),
            Ok(Proof::ApprovalRequired { .. })
        ));
        assert!(session.paired_key().is_none());
    }

    #[test]
    fn invalid_proof_is_terminal() {
        let dir = tempfile::tempdir().expect("dir");
        let store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        let mut session = PairingSession::new("extension".into(), KnownBrowser::Firefox);
        session.hello(2, &encoded, &store).expect("hello");
        assert!(matches!(
            session.prove("invalid", &store),
            Err(ErrorCode::Denied)
        ));
        assert!(matches!(
            session.hello(2, &encoded, &store),
            Err(ErrorCode::Denied)
        ));
        assert!(session.paired_key().is_none());
    }

    #[test]
    fn only_the_current_extension_protocol_is_accepted() {
        let dir = tempfile::tempdir().expect("dir");
        let store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[7_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        for version in [0, 1, 3] {
            let mut session = PairingSession::new("extension".into(), KnownBrowser::Firefox);
            assert!(
                matches!(
                    session.hello(version, &encoded, &store),
                    Err(ErrorCode::BadRequest)
                ),
                "protocol {version}"
            );
        }
        assert_eq!(EXTENSION_PROTOCOL_VERSION, 2);
        let mut session = PairingSession::new("extension".into(), KnownBrowser::Firefox);
        assert!(session.hello(2, &encoded, &store).is_ok());
    }

    fn approved_as(browser: KnownBrowser) -> (tempfile::TempDir, PairingStore, SigningKey, String) {
        let dir = tempfile::tempdir().expect("dir");
        let mut store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[9_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        let bytes = public_key(&encoded).expect("public key");
        store
            .approve(&bytes, browser, "extension", 1)
            .expect("approve");
        (dir, store, key, encoded)
    }

    #[test]
    fn a_key_paired_in_a_verified_browser_is_refused_from_an_unverified_one() {
        let (_dir, store, key, encoded) = approved_as(KnownBrowser::Chrome);
        let mut session = PairingSession::new("extension".into(), KnownBrowser::UnverifiedChromium);
        assert!(matches!(
            session.hello(2, &encoded, &store),
            Err(ErrorCode::Denied)
        ));
        // Terminal: no challenge to sign, no pending key to approve.
        assert!(matches!(
            session.prove(&sign(&key, "AAAA", "extension"), &store),
            Err(ErrorCode::Unpaired)
        ));
        assert!(session.pending_key().is_none());
        assert!(session.paired_key().is_none());
    }

    #[test]
    fn verified_browsers_share_pairings_and_an_unverified_pairing_works_anywhere() {
        for (stored, connection) in [
            (KnownBrowser::Chrome, KnownBrowser::Brave),
            (KnownBrowser::Chrome, KnownBrowser::Chrome),
            (
                KnownBrowser::UnverifiedChromium,
                KnownBrowser::UnverifiedChromium,
            ),
            (KnownBrowser::UnverifiedChromium, KnownBrowser::Helium),
        ] {
            let (_dir, store, key, encoded) = approved_as(stored);
            let mut session = PairingSession::new("extension".into(), connection);
            let challenge = session.hello(2, &encoded, &store).expect("hello");
            assert!(challenge.known, "{stored:?} from {connection:?}");
            assert!(matches!(
                session.prove(&sign(&key, &challenge.challenge, "extension"), &store),
                Ok(Proof::Paired)
            ));
        }
    }

    #[test]
    fn a_verified_pairing_made_between_hello_and_prove_still_refuses_the_unverified() {
        let dir = tempfile::tempdir().expect("dir");
        let mut store = PairingStore::load(&dir.path().join("browsers.json")).expect("store");
        let key = SigningKey::from_bytes((&[9_u8; 32]).into()).expect("key");
        let encoded = STANDARD.encode(key.verifying_key().to_sec1_point(false).as_bytes());
        let mut session = PairingSession::new("extension".into(), KnownBrowser::UnverifiedChromium);
        let challenge = session.hello(2, &encoded, &store).expect("hello");
        assert!(!challenge.known);
        store
            .approve(
                &public_key(&encoded).expect("key"),
                KnownBrowser::Edge,
                "extension",
                1,
            )
            .expect("approve");
        assert!(matches!(
            session.prove(&sign(&key, &challenge.challenge, "extension"), &store),
            Err(ErrorCode::Denied)
        ));
        assert!(session.pending_key().is_none());
    }
}
