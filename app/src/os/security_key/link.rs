//! A security key reached over NFC or Bluetooth. A CTAP2 key goes through authenticator-rs's own
//! `ctap2::sign`, as a USB key does, so PIN, user verification and the AppID fallback are the
//! same code; a key that only speaks U2F goes through [`super::u2f`], since authenticator-rs keeps
//! the type of U2F status words private and so its U2F requests cannot run over another transport.

use std::{fmt, io, sync::atomic::AtomicBool};

use authenticator::{
    AuthenticatorInfo, FidoDevice, FidoDeviceIO, FidoProtocol, SignResult,
    crypto::SharedSecret,
    ctap2::{
        self,
        commands::{
            RequestCtap1, RequestCtap2,
            get_info::{AuthenticatorVersion, GetInfo},
        },
    },
    errors::HIDError,
    statecallback::StateCallback,
};

use super::{KeyRequest, Source, outcome, u2f};

/// Moves whole FIDO messages to and from one key; the transport does the framing.
pub(super) trait FrameLink {
    /// A CTAP2 request (command byte, CBOR) and its answer (status byte, CBOR).
    fn cbor(&mut self, request: &[u8], alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>>;
    /// A U2F request and its answer: response data, then SW1 SW2.
    fn u2f(
        &mut self,
        ins: u8,
        p1: u8,
        data: &[u8],
        alive: &dyn Fn() -> bool,
    ) -> io::Result<Vec<u8>>;
    /// Whether the key said it speaks CTAP2 when it was selected.
    fn offers_ctap2(&self) -> bool;
}

/// Answers `request` with the key behind `link`, then reports to `request.finish`.
pub(super) fn sign_with(
    link: impl FrameLink,
    source: Source,
    request: &KeyRequest,
    alive: &AtomicBool,
) {
    let wanted = || request.wanted(alive);
    let mut device = LinkDevice {
        link,
        source,
        info: None,
        secret: None,
    };
    let info = if device.link.offers_ctap2() {
        device
            .send_cbor_cancellable(&GetInfo::default(), &wanted)
            .ok()
    } else {
        None
    };
    match info {
        Some(info) if info.max_supported_version() != AuthenticatorVersion::U2F_V2 => {
            device.set_authenticator_info(info);
            let finish = std::sync::Arc::clone(&request.finish);
            let client_data = request.client_data.clone();
            let only_allowed = request.only_allowed.clone();
            let callback = StateCallback::new(Box::new(
                move |result: authenticator::Result<SignResult>| {
                    finish.done(source, outcome(result, &client_data, only_allowed));
                },
            ));
            ctap2::sign(
                &mut device,
                request.args.clone(),
                request.status.clone(),
                callback,
                &wanted,
            );
        }
        _ => {
            let result = u2f::sign(
                &mut device.link,
                &request.args,
                &request.client_data,
                &request.status,
                &wanted,
            );
            request.finish.done(source, result);
        }
    }
}

struct LinkDevice<L> {
    link: L,
    source: Source,
    info: Option<AuthenticatorInfo>,
    secret: Option<SharedSecret>,
}

impl<L> fmt::Debug for LinkDevice<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} security key", self.source)
    }
}

impl<L: FrameLink> FidoDeviceIO for LinkDevice<L> {
    fn send_msg_cancellable<Out, Req: RequestCtap1<Output = Out> + RequestCtap2<Output = Out>>(
        &mut self,
        msg: &Req,
        keep_alive: &dyn Fn() -> bool,
    ) -> Result<Out, HIDError> {
        self.send_cbor_cancellable(msg, keep_alive)
    }

    fn send_cbor_cancellable<Req: RequestCtap2>(
        &mut self,
        msg: &Req,
        keep_alive: &dyn Fn() -> bool,
    ) -> Result<Req::Output, HIDError> {
        let mut request = vec![msg.command() as u8];
        request.extend(msg.wire_format()?);
        let response = self.link.cbor(&request, keep_alive)?;
        msg.handle_response_ctap2(self, &response)
    }

    fn send_ctap1_cancellable<Req: RequestCtap1>(
        &mut self,
        _msg: &Req,
        _keep_alive: &dyn Fn() -> bool,
    ) -> Result<Req::Output, HIDError> {
        Err(HIDError::UnsupportedCommand)
    }
}

impl<L: FrameLink> FidoDevice for LinkDevice<L> {
    fn pre_init(&mut self) -> Result<(), HIDError> {
        Ok(())
    }

    fn initialized(&self) -> bool {
        true
    }

    fn is_u2f(&mut self) -> bool {
        true
    }

    fn should_try_ctap2(&self) -> bool {
        true
    }

    fn get_authenticator_info(&self) -> Option<&AuthenticatorInfo> {
        self.info.as_ref()
    }

    fn set_authenticator_info(&mut self, authenticator_info: AuthenticatorInfo) {
        self.info = Some(authenticator_info);
    }

    fn get_protocol(&self) -> FidoProtocol {
        FidoProtocol::CTAP2
    }

    fn downgrade_to_ctap1(&mut self) {}

    fn get_shared_secret(&self) -> Option<&SharedSecret> {
        self.secret.as_ref()
    }

    fn set_shared_secret(&mut self, secret: SharedSecret) {
        self.secret = Some(secret);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex, atomic::AtomicBool, mpsc::channel},
        time::{Duration, Instant},
    };

    use authenticator::authenticatorservice::SignArgs;
    use authenticator::ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, Transport,
        UserVerificationRequirement,
    };
    use vk_webauthn::{Ceremony, ClientDataJson};

    use super::*;
    use crate::{
        hooks::{HookError, HookResult, KeyEvent},
        os::security_key::{Finish, PinSlot},
    };

    /// What the key was asked: CTAP2 commands by their command byte, and U2F requests.
    #[derive(Default)]
    struct Asked {
        ctap2: Vec<u8>,
        u2f: usize,
    }

    /// Offers CTAP2 or not, answers GetInfo with `get_info`, any other CTAP2 command with
    /// CTAP2_ERR_NO_CREDENTIALS and every U2F request with "wrong key handle".
    struct ScriptedLink {
        offers_ctap2: bool,
        get_info: io::Result<Vec<u8>>,
        asked: Arc<Mutex<Asked>>,
    }

    impl FrameLink for ScriptedLink {
        fn cbor(&mut self, request: &[u8], _alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
            self.asked.lock().expect("asked").ctap2.push(request[0]);
            match request[0] {
                GET_INFO => match &self.get_info {
                    Ok(answer) => Ok(answer.clone()),
                    Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
                },
                _ => Ok(vec![CTAP2_ERR_NO_CREDENTIALS]),
            }
        }

        fn u2f(
            &mut self,
            _ins: u8,
            _p1: u8,
            _data: &[u8],
            _alive: &dyn Fn() -> bool,
        ) -> io::Result<Vec<u8>> {
            self.asked.lock().expect("asked").u2f += 1;
            Ok(vec![0x6A, 0x80])
        }

        fn offers_ctap2(&self) -> bool {
            self.offers_ctap2
        }
    }

    const GET_INFO: u8 = 0x04;
    const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;

    /// A GetInfo answer: status 00, then {1: [version], 3: a zero AAGUID}.
    fn get_info(version: &str) -> Vec<u8> {
        let mut answer = vec![
            0x00,
            0xA2,
            0x01,
            0x81,
            0x60 + u8::try_from(version.len()).expect("short"),
        ];
        answer.extend_from_slice(version.as_bytes());
        answer.extend([0x03, 0x50]);
        answer.extend([0; 16]);
        answer
    }

    /// Runs `sign_with` over `link`; what the key was asked, and the request's result.
    fn sign(link: ScriptedLink) -> (Asked, HookResult<vk_webauthn::Assertion>) {
        let asked = Arc::clone(&link.asked);
        let (events, mut received) = tokio::sync::mpsc::unbounded_channel();
        let (status, _updates) = channel();
        let request = KeyRequest {
            args: SignArgs {
                client_data_hash: [7; 32],
                origin: "https://vault.example.com".to_owned(),
                relying_party_id: "vault.example.com".to_owned(),
                allow_list: vec![PublicKeyCredentialDescriptor {
                    id: b"key".to_vec(),
                    transports: vec![Transport::NFC],
                }],
                user_verification_req: UserVerificationRequirement::Discouraged,
                user_presence_req: true,
                extensions: AuthenticationExtensionsClientInputs::default(),
                pin: None,
                use_ctap1_fallback: false,
            },
            client_data: ClientDataJson::new(
                Ceremony::Get,
                b"challenge",
                "https://vault.example.com",
            ),
            only_allowed: Some(b"key".to_vec()),
            status,
            finish: Arc::new(Finish::new(events, PinSlot::default())),
            deadline: Instant::now() + Duration::from_secs(10),
        };
        sign_with(link, Source::Nfc, &request, &AtomicBool::new(true));
        let Ok(KeyEvent::Done(result)) = received.try_recv() else {
            panic!("the request was not answered");
        };
        let asked = std::mem::take(&mut *asked.lock().expect("asked"));
        (asked, result)
    }

    fn link(offers_ctap2: bool, get_info: io::Result<Vec<u8>>) -> ScriptedLink {
        ScriptedLink {
            offers_ctap2,
            get_info,
            asked: Arc::default(),
        }
    }

    #[test]
    fn a_key_that_offers_only_u2f_gets_no_ctap2_request() {
        let (asked, result) = sign(link(false, Ok(get_info("FIDO_2_0"))));
        assert_eq!(asked.ctap2, Vec::<u8>::new());
        assert_eq!(asked.u2f, 1);
        assert!(matches!(result, Err(HookError::Failed(_))));
    }

    #[test]
    fn a_ctap2_key_signs_through_ctap2() {
        let (asked, result) = sign(link(true, Ok(get_info("FIDO_2_0"))));
        assert_eq!(asked.ctap2.first(), Some(&GET_INFO));
        assert!(
            asked.ctap2.contains(&0x02),
            "GetAssertion went over CTAP2: {:?}",
            asked.ctap2
        );
        assert_eq!(asked.u2f, 0);
        assert!(result.is_err());
    }

    #[test]
    fn a_key_whose_get_info_says_u2f_or_fails_falls_back_to_u2f() {
        for get_info in [Ok(get_info("U2F_V2")), Err(io::Error::other("lost"))] {
            let (asked, result) = sign(link(true, get_info));
            assert_eq!(asked.ctap2, [GET_INFO]);
            assert_eq!(asked.u2f, 1);
            assert!(matches!(result, Err(HookError::Failed(_))));
        }
    }
}
