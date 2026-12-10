//! U2F (CTAP1) authentication for keys that only speak U2F over NFC or Bluetooth, mapped from
//! WebAuthn as CTAP 2.1 §10.3 does: each allowed key handle is checked with "check-only" for the
//! rpId and then for the AppID, and the first one the key knows signs. The authenticator data is
//! the application parameter, the user-presence byte and the counter.

use std::{io, sync::mpsc::Sender, thread, time::Duration};

use authenticator::{
    StatusUpdate, authenticatorservice::SignArgs, ctap2::server::UserVerificationRequirement,
};
use sha2::{Digest, Sha256};
use vk_webauthn::{Assertion, ClientDataJson};

use super::link::FrameLink;
use crate::hooks::{HookError, HookResult};

const INS_AUTHENTICATE: u8 = 0x02;
const P1_CHECK_ONLY: u8 = 0x07;
const P1_ENFORCE_PRESENCE: u8 = 0x03;
const SW_NO_ERROR: [u8; 2] = [0x90, 0x00];
/// The key wants a touch, or for "check-only" knows the key handle.
const SW_CONDITIONS_NOT_SATISFIED: [u8; 2] = [0x69, 0x85];
const PRESENCE_RETRY: Duration = Duration::from_millis(200);

pub(super) fn sign(
    link: &mut impl FrameLink,
    args: &SignArgs,
    client_data: &ClientDataJson,
    status: &Sender<StatusUpdate>,
    alive: &dyn Fn() -> bool,
) -> HookResult<Assertion> {
    if matches!(
        args.user_verification_req,
        UserVerificationRequirement::Required
    ) {
        return Err(failed(
            "This security key cannot check a PIN, which the server asks for",
        ));
    }
    let mut applications = vec![(sha256(&args.relying_party_id), false)];
    if let Some(app_id) = &args.extensions.app_id {
        applications.push((sha256(app_id), true));
    }
    let Some(KnownHandle {
        key_handle,
        application,
        appid: appid_used,
    }) = known_key_handle(link, args, &applications, alive)?
    else {
        return Err(failed(
            "This security key is not registered for this account",
        ));
    };
    let request = authenticate_request(&args.client_data_hash, &application, &key_handle);
    let mut asked_for_touch = false;
    while alive() {
        let response = link
            .u2f(INS_AUTHENTICATE, P1_ENFORCE_PRESENCE, &request, alive)
            .map_err(|error| link_error(&error))?;
        match split_status(&response)? {
            (body, SW_NO_ERROR) => {
                let [presence, c0, c1, c2, c3, signature @ ..] = body else {
                    return Err(failed("The security key sent a short answer"));
                };
                let mut authenticator_data = application.to_vec();
                authenticator_data.extend([*presence, *c0, *c1, *c2, *c3]);
                return Ok(Assertion {
                    credential_id: key_handle,
                    authenticator_data,
                    client_data_json: client_data.as_bytes().to_vec(),
                    signature: signature.to_vec(),
                    user_handle: None,
                    appid_used: args.extensions.app_id.as_ref().map(|_| appid_used),
                });
            }
            (_, SW_CONDITIONS_NOT_SATISFIED) => {
                if !asked_for_touch {
                    let _ = status.send(StatusUpdate::PresenceRequired);
                    asked_for_touch = true;
                }
                thread::sleep(PRESENCE_RETRY);
            }
            (_, other) => {
                tracing::warn!(status = ?other, "U2F authenticate refused");
                return Err(failed("The security key could not be used"));
            }
        }
    }
    Err(HookError::Cancelled)
}

/// An allowed key handle the key knows, the application parameter it knows it for and whether
/// that parameter is the appid's.
struct KnownHandle {
    key_handle: Vec<u8>,
    application: [u8; 32],
    appid: bool,
}

/// The first allowed key handle the key knows.
fn known_key_handle(
    link: &mut impl FrameLink,
    args: &SignArgs,
    applications: &[([u8; 32], bool)],
    alive: &dyn Fn() -> bool,
) -> HookResult<Option<KnownHandle>> {
    for (application, appid) in applications {
        for credential in &args.allow_list {
            if !alive() {
                return Err(HookError::Cancelled);
            }
            if credential.id.len() > usize::from(u8::MAX) {
                continue;
            }
            let request = authenticate_request(&args.client_data_hash, application, &credential.id);
            let response = link
                .u2f(INS_AUTHENTICATE, P1_CHECK_ONLY, &request, alive)
                .map_err(|error| link_error(&error))?;
            if split_status(&response)?.1 == SW_CONDITIONS_NOT_SATISFIED {
                return Ok(Some(KnownHandle {
                    key_handle: credential.id.clone(),
                    application: *application,
                    appid: *appid,
                }));
            }
        }
    }
    Ok(None)
}

/// Challenge parameter, application parameter, key handle length and key handle.
fn authenticate_request(
    challenge: &[u8; 32],
    application: &[u8; 32],
    key_handle: &[u8],
) -> Vec<u8> {
    let mut request = Vec::with_capacity(65 + key_handle.len());
    request.extend_from_slice(challenge);
    request.extend_from_slice(application);
    request.push(u8::try_from(key_handle.len()).unwrap_or(u8::MAX));
    request.extend_from_slice(key_handle);
    request
}

fn split_status(response: &[u8]) -> HookResult<(&[u8], [u8; 2])> {
    match response {
        [body @ .., sw1, sw2] => Ok((body, [*sw1, *sw2])),
        _ => Err(failed("The security key sent a short answer")),
    }
}

fn sha256(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn link_error(error: &io::Error) -> HookError {
    if error.kind() == io::ErrorKind::Interrupted {
        return HookError::Cancelled;
    }
    tracing::warn!(%error, "security key connection failed");
    failed("The connection to the security key was lost")
}

fn failed(text: &str) -> HookError {
    HookError::Failed(text.to_owned())
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::mpsc::channel};

    use authenticator::ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, Transport,
    };
    use vk_webauthn::Ceremony;

    use super::*;

    /// Answers U2F requests from a script and records them as (P1, key handle, application).
    #[derive(Default)]
    struct ScriptedKey {
        answers: VecDeque<Vec<u8>>,
        requests: Vec<(u8, Vec<u8>, Vec<u8>)>,
    }

    impl FrameLink for ScriptedKey {
        fn cbor(&mut self, _request: &[u8], _alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
            unreachable!("a U2F key gets no CTAP2 request")
        }

        fn u2f(
            &mut self,
            ins: u8,
            p1: u8,
            data: &[u8],
            _alive: &dyn Fn() -> bool,
        ) -> io::Result<Vec<u8>> {
            assert_eq!(ins, INS_AUTHENTICATE);
            self.requests
                .push((p1, data[65..].to_vec(), data[32..64].to_vec()));
            Ok(self.answers.pop_front().expect("a scripted answer"))
        }

        fn offers_ctap2(&self) -> bool {
            false
        }
    }

    fn args(app_id: Option<&str>, user_verification: UserVerificationRequirement) -> SignArgs {
        SignArgs {
            client_data_hash: [7; 32],
            origin: "https://vault.example.com".to_owned(),
            relying_party_id: "vault.example.com".to_owned(),
            allow_list: [b"first".to_vec(), b"second".to_vec()]
                .into_iter()
                .map(|id| PublicKeyCredentialDescriptor {
                    id,
                    transports: vec![Transport::NFC],
                })
                .collect(),
            user_verification_req: user_verification,
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                app_id: app_id.map(str::to_owned),
                ..AuthenticationExtensionsClientInputs::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        }
    }

    fn client_data() -> ClientDataJson {
        ClientDataJson::new(Ceremony::Get, b"challenge", "https://vault.example.com")
    }

    #[test]
    fn a_handle_known_only_for_the_appid_signs_for_the_appid_after_a_touch() {
        let app_id = "https://vault.example.com/app-id.json";
        let mut key = ScriptedKey {
            answers: VecDeque::from([
                vec![0x6A, 0x80],
                vec![0x6A, 0x80],
                vec![0x6A, 0x80],
                vec![0x69, 0x85],
                vec![0x69, 0x85],
                vec![0x01, 0, 0, 0, 9, 0x30, 0x44, 0x90, 0x00],
            ]),
            ..ScriptedKey::default()
        };
        let (status, updates) = channel();
        let assertion = sign(
            &mut key,
            &args(Some(app_id), UserVerificationRequirement::Discouraged),
            &client_data(),
            &status,
            &|| true,
        )
        .expect("signed");

        let rp = sha256("vault.example.com").to_vec();
        let appid_parameter = sha256(app_id).to_vec();
        assert_eq!(
            key.requests,
            [
                (P1_CHECK_ONLY, b"first".to_vec(), rp.clone()),
                (P1_CHECK_ONLY, b"second".to_vec(), rp),
                (P1_CHECK_ONLY, b"first".to_vec(), appid_parameter.clone()),
                (P1_CHECK_ONLY, b"second".to_vec(), appid_parameter.clone()),
                (
                    P1_ENFORCE_PRESENCE,
                    b"second".to_vec(),
                    appid_parameter.clone()
                ),
                (
                    P1_ENFORCE_PRESENCE,
                    b"second".to_vec(),
                    appid_parameter.clone()
                ),
            ]
        );
        assert_eq!(assertion.credential_id, b"second");
        let mut authenticator_data = appid_parameter;
        authenticator_data.extend([0x01, 0, 0, 0, 9]);
        assert_eq!(assertion.authenticator_data, authenticator_data);
        assert_eq!(assertion.signature, [0x30, 0x44]);
        assert_eq!(assertion.appid_used, Some(true));
        assert_eq!(assertion.client_data_json, client_data().as_bytes());
        assert!(matches!(
            updates.try_iter().collect::<Vec<_>>().as_slice(),
            [StatusUpdate::PresenceRequired]
        ));
    }

    #[test]
    fn a_handle_known_for_the_rp_id_does_not_report_the_appid() {
        let mut key = ScriptedKey {
            answers: VecDeque::from([vec![0x69, 0x85], vec![0x05, 0, 0, 1, 0, 0x30, 0x90, 0x00]]),
            ..ScriptedKey::default()
        };
        let (status, _updates) = channel();
        let assertion = sign(
            &mut key,
            &args(None, UserVerificationRequirement::Preferred),
            &client_data(),
            &status,
            &|| true,
        )
        .expect("signed");
        assert_eq!(assertion.credential_id, b"first");
        assert_eq!(assertion.appid_used, None);
        assert_eq!(
            &assertion.authenticator_data[..32],
            sha256("vault.example.com")
        );
    }

    #[test]
    fn an_unknown_key_and_a_required_pin_are_refused() {
        let mut key = ScriptedKey {
            answers: VecDeque::from([vec![0x6A, 0x80], vec![0x6A, 0x80]]),
            ..ScriptedKey::default()
        };
        let (status, _updates) = channel();
        let unknown = sign(
            &mut key,
            &args(None, UserVerificationRequirement::Discouraged),
            &client_data(),
            &status,
            &|| true,
        );
        assert!(
            matches!(unknown, Err(HookError::Failed(ref text)) if text.contains("not registered"))
        );

        let mut untouched = ScriptedKey::default();
        let pin = sign(
            &mut untouched,
            &args(None, UserVerificationRequirement::Required),
            &client_data(),
            &status,
            &|| true,
        );
        assert!(matches!(pin, Err(HookError::Failed(ref text)) if text.contains("PIN")));
        assert_eq!(untouched.requests, Vec::new());
    }
}
