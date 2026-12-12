//! Security keys with Mozilla's `authenticator` crate (CTAP2 and CTAP1/U2F): over USB HID, held to
//! an NFC reader (`nfc.rs`) and, when the user asks, paired over Bluetooth (`ble.rs`). All of
//! them run at once and the first answer wins (`Finish`). It runs in the `--ui` process: an
//! assertion carries no secret, and the login window that shows the touch and PIN prompts lives
//! here.
//!
//! On Windows the same trait is served by `webauthn.dll` (`windows.rs`), which reaches NFC and
//! Bluetooth keys on its own.
//!
//! macOS asks for no permission for USB: FIDO devices (HID usage page 0xF1D0) are not keyboards,
//! so Input Monitoring does not apply to them. Bluetooth asks once (`NSBluetoothAlwaysUsageDescription`).

#[cfg(not(windows))]
use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(not(windows))]
use authenticator::{
    Pin, SignResult, StatusPinUv, StatusUpdate,
    authenticatorservice::{AuthenticatorService, SignArgs},
    ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, Transport,
        UserVerificationRequirement,
    },
    errors::{AuthenticatorError, PinError, U2FTokenError},
    statecallback::StateCallback,
};
use vk_webauthn::RequestOptions;
#[cfg(not(windows))]
use vk_webauthn::{Assertion, Ceremony, ClientDataJson, UserVerification};
#[cfg(not(windows))]
use zeroize::Zeroizing;

#[cfg(not(windows))]
use crate::hooks::KeyEvent;
use crate::hooks::{HookError, HookResult, KeyCeremony, KeyEvents, SecurityKeys};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod ble;
#[cfg(not(windows))]
mod link;
#[cfg(not(windows))]
mod nfc;
#[cfg(any(windows, test))]
mod status;
#[cfg(not(windows))]
mod u2f;
#[cfg(windows)]
mod windows;

/// Vaultwarden asks for 60 s; a missing or absurd timeout gets the WebAuthn default range.
const DEFAULT_TIMEOUT_MS: u64 = 60_000;
const MAX_TIMEOUT_MS: u64 = 600_000;

pub struct HardwareSecurityKeys;

fn origin_parts(origin: &str) -> HookResult<(String, String)> {
    let url = url::Url::parse(origin)
        .map_err(|_| HookError::Failed("The server address has no host".to_owned()))?;
    let host = url
        .host_str()
        .map(str::to_owned)
        .ok_or_else(|| HookError::Failed("The server address has no host".to_owned()))?;
    Ok((url.scheme().to_owned(), host))
}

/// Whether the server at `host` may ask for a signature for `rp_id`. A browser enforces this
/// before it signs; without it a malicious server could have the key sign for another site and
/// learn that site's credential ids. Equal hosts always pass, so a server reached by its IP
/// address keeps working although browsers refuse WebAuthn there.
fn serves_rp_id(rp_id: &str, host: &str) -> bool {
    rp_id
        .trim_end_matches('.')
        .eq_ignore_ascii_case(host.trim_end_matches('.'))
        || vk_vault::uri_match::valid_rp_id(rp_id, host)
}

fn relying_party(options: &RequestOptions, origin: &str) -> HookResult<String> {
    let (_, host) = origin_parts(origin)?;
    let Some(rp_id) = &options.rp_id else {
        return Ok(host);
    };
    if serves_rp_id(rp_id, &host) {
        Ok(rp_id.clone())
    } else {
        Err(HookError::Failed(format!(
            "The server asked the security key to sign in to another site, not {host}"
        )))
    }
}

/// The FIDO U2F AppID of the request, held to the same rule as the relying party: an https URL
/// (or plain http only when the server itself is a local http server) on the server's host or a
/// parent domain of it.
fn app_id(options: &RequestOptions, origin: &str) -> HookResult<Option<String>> {
    let Some(app_id) = &options.extensions.appid else {
        return Ok(None);
    };
    let (origin_scheme, host) = origin_parts(origin)?;
    let allowed = url::Url::parse(app_id).is_ok_and(|url| {
        let scheme_ok =
            url.scheme() == "https" || (origin_scheme == "http" && url.scheme() == "http");
        scheme_ok
            && url
                .host_str()
                .is_some_and(|app_host| serves_rp_id(app_host, &host))
    });
    if allowed {
        Ok(Some(app_id.clone()))
    } else {
        Err(HookError::Failed(format!(
            "The server sent a security key AppID that does not belong to {host}"
        )))
    }
}

#[cfg(windows)]
impl SecurityKeys for HardwareSecurityKeys {
    fn sign(
        &self,
        options: RequestOptions,
        origin: String,
        parent: Option<u64>,
        _bluetooth: bool,
        events: KeyEvents,
    ) -> HookResult<Box<dyn KeyCeremony>> {
        windows::sign(&options, &origin, parent, events)
    }
}

#[cfg(not(windows))]
impl SecurityKeys for HardwareSecurityKeys {
    fn sign(
        &self,
        options: RequestOptions,
        origin: String,
        _parent: Option<u64>,
        bluetooth: bool,
        events: KeyEvents,
    ) -> HookResult<Box<dyn KeyCeremony>> {
        let rp_id = relying_party(&options, &origin)?;
        let app_id = app_id(&options, &origin)?;
        let client_data = ClientDataJson::new(Ceremony::Get, &options.challenge.0, &origin);
        let only_allowed = match options.allow_credentials.as_slice() {
            [single] => Some(single.id.0.clone()),
            _ => None,
        };
        let args = SignArgs {
            client_data_hash: client_data.hash(),
            origin,
            relying_party_id: rp_id,
            allow_list: options
                .allow_credentials
                .iter()
                .map(|credential| PublicKeyCredentialDescriptor {
                    id: credential.id.0.clone(),
                    transports: vec![Transport::USB],
                })
                .collect(),
            user_verification_req: match options.user_verification {
                UserVerification::Required => UserVerificationRequirement::Required,
                UserVerification::Preferred => UserVerificationRequirement::Preferred,
                UserVerification::Discouraged => UserVerificationRequirement::Discouraged,
            },
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                app_id,
                ..AuthenticationExtensionsClientInputs::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        };
        let timeout = options
            .timeout
            .filter(|ms| *ms > 0)
            .map_or(DEFAULT_TIMEOUT_MS, |ms| ms.min(MAX_TIMEOUT_MS));

        let pin = PinSlot::default();
        let (status_tx, status_rx) = channel();
        let status_events = events.clone();
        let status_pin = pin.clone();
        thread::Builder::new()
            .name("security-key-status".to_owned())
            .spawn(move || {
                for update in status_rx {
                    if let Some(event) = status_event(update, &status_pin) {
                        let _ = status_events.send(event);
                    }
                }
            })
            .map_err(|error| HookError::Failed(error.to_string()))?;

        let finish = Arc::new(Finish::new(events, pin.clone()));
        let usb_finish = Arc::clone(&finish);
        let usb_client_data = client_data.clone();
        let usb_only_allowed = only_allowed.clone();
        let callback = StateCallback::new(Box::new(
            move |result: authenticator::Result<SignResult>| {
                let result = outcome(result, &usb_client_data, usb_only_allowed);
                usb_finish.done(Source::Usb, result);
            },
        ));
        let mut service = AuthenticatorService::new().map_err(|error| platform_error(&error))?;
        service.add_u2f_usb_hid_platform_transports();
        service
            .sign(timeout, args.clone(), status_tx.clone(), callback)
            .map_err(|error| platform_error(&error))?;
        let service = Arc::new(Mutex::new(service));
        let usb_service = Arc::clone(&service);
        finish.on_done(Source::Usb, move || cancel_service(&usb_service));

        let request = Arc::new(KeyRequest {
            args,
            client_data,
            only_allowed,
            status: status_tx,
            finish: Arc::clone(&finish),
            deadline: Instant::now() + Duration::from_millis(timeout),
        });
        let mut searches = vec![start_search(Source::Nfc, &request, nfc::search)];
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if bluetooth {
            searches.push(start_search(Source::Bluetooth, &request, ble::search));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = bluetooth;
        Ok(Box::new(HardwareCeremony {
            service,
            searches,
            pin,
        }))
    }

    fn bluetooth_on_request(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "macos"))
    }
}

/// What every transport's search needs to answer the request on its own.
#[cfg(not(windows))]
struct KeyRequest {
    args: SignArgs,
    client_data: ClientDataJson,
    only_allowed: Option<Vec<u8>>,
    status: Sender<StatusUpdate>,
    finish: Arc<Finish>,
    deadline: Instant,
}

#[cfg(not(windows))]
impl KeyRequest {
    /// Whether a search should go on: not cancelled, not answered, not past the timeout.
    fn wanted(&self, alive: &AtomicBool) -> bool {
        alive.load(Ordering::SeqCst) && !self.finish.is_done() && Instant::now() < self.deadline
    }
}

#[cfg(not(windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Usb,
    Nfc,
    Bluetooth,
}

/// The first transport to answer ends the request: its result goes to the login window and the
/// other transports are stopped.
#[cfg(not(windows))]
struct Finish {
    events: KeyEvents,
    /// Closed once the request is answered, so no transport waits on a PIN after that.
    pin: PinSlot,
    state: Mutex<FinishState>,
}

#[cfg(not(windows))]
#[derive(Default)]
struct FinishState {
    done: bool,
    stops: Vec<(Source, Box<dyn FnOnce() + Send>)>,
}

#[cfg(not(windows))]
impl Finish {
    fn new(events: KeyEvents, pin: PinSlot) -> Self {
        Self {
            events,
            pin,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FinishState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_done(&self) -> bool {
        self.state().done
    }

    /// `stop` runs once another transport has answered, or at once if one already has.
    fn on_done(&self, owner: Source, stop: impl FnOnce() + Send + 'static) {
        let mut state = self.state();
        if state.done {
            drop(state);
            stop();
        } else {
            state.stops.push((owner, Box::new(stop)));
        }
    }

    fn done(&self, source: Source, result: HookResult<Assertion>) {
        let stops = {
            let mut state = self.state();
            if state.done {
                return;
            }
            state.done = true;
            std::mem::take(&mut state.stops)
        };
        // A transport waiting for a PIN gets a cancel, so its thread ends and a stop that waits
        // for that thread returns; the result goes out before any stop can hold it up.
        self.pin.close();
        let _ = self.events.send(KeyEvent::Done(result));
        for (owner, stop) in stops {
            if owner != source {
                stop();
            }
        }
    }
}

/// An NFC or Bluetooth search, on its own thread until `alive` goes false or it answers.
#[cfg(not(windows))]
fn start_search(
    source: Source,
    request: &Arc<KeyRequest>,
    search: fn(&KeyRequest, &AtomicBool),
) -> Arc<AtomicBool> {
    let alive = Arc::new(AtomicBool::new(true));
    let stop = Arc::clone(&alive);
    request
        .finish
        .on_done(source, move || stop.store(false, Ordering::SeqCst));
    let thread_request = Arc::clone(request);
    let thread_alive = Arc::clone(&alive);
    let spawned = thread::Builder::new()
        .name(format!("security-key-{source:?}").to_lowercase())
        .spawn(move || search(&thread_request, &thread_alive));
    if let Err(error) = spawned {
        tracing::warn!(%error, ?source, "cannot start the security key search");
    }
    alive
}

#[cfg(not(windows))]
fn cancel_service(service: &Mutex<AuthenticatorService>) {
    let result = service
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .cancel();
    if let Err(error) = result {
        tracing::debug!(%error, "security key cancel");
    }
}

/// Where the key's last PIN request waits for the answer. Once closed, a PIN request is
/// refused at once: dropping its sender cancels it.
#[cfg(not(windows))]
#[derive(Clone, Default)]
struct PinSlot(Arc<Mutex<PinWait>>);

#[cfg(not(windows))]
#[derive(Default)]
struct PinWait {
    sender: Option<Sender<Pin>>,
    closed: bool,
}

#[cfg(not(windows))]
impl PinSlot {
    fn lock(&self) -> std::sync::MutexGuard<'_, PinWait> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait(&self, sender: Sender<Pin>) {
        let mut wait = self.lock();
        if !wait.closed {
            wait.sender = Some(sender);
        }
    }

    fn take(&self) -> Option<Sender<Pin>> {
        self.lock().sender.take()
    }

    fn close(&self) {
        let mut wait = self.lock();
        wait.closed = true;
        wait.sender = None;
    }
}

#[cfg(not(windows))]
struct HardwareCeremony {
    service: Arc<Mutex<AuthenticatorService>>,
    searches: Vec<Arc<AtomicBool>>,
    pin: PinSlot,
}

#[cfg(not(windows))]
impl KeyCeremony for HardwareCeremony {
    fn enter_pin(&self, pin: Zeroizing<String>) {
        if let Some(sender) = self.pin.take() {
            let _ = sender.send(Pin::new(&pin));
        }
    }

    fn cancel(&self) {
        // Dropping a pending PIN request lets the state machine see the cancel at once.
        drop(self.pin.take());
        for alive in &self.searches {
            alive.store(false, Ordering::SeqCst);
        }
        cancel_service(&self.service);
    }
}

#[cfg(not(windows))]
fn status_event(update: StatusUpdate, pin: &PinSlot) -> Option<KeyEvent> {
    match update {
        StatusUpdate::PresenceRequired => Some(KeyEvent::Touch),
        StatusUpdate::SelectDeviceNotice => Some(KeyEvent::ChooseKey),
        StatusUpdate::PinUvError(StatusPinUv::PinRequired(sender)) => {
            pin.wait(sender);
            Some(KeyEvent::Pin {
                wrong: false,
                attempts_left: None,
            })
        }
        StatusUpdate::PinUvError(StatusPinUv::InvalidPin(sender, attempts_left)) => {
            pin.wait(sender);
            Some(KeyEvent::Pin {
                wrong: true,
                attempts_left,
            })
        }
        // A 2FA challenge always names the allowed credential; take the first account.
        StatusUpdate::SelectResultNotice(sender, _) => {
            let _ = sender.send(Some(0));
            None
        }
        // The other PIN states end the request; its error reaches the result callback.
        StatusUpdate::PinUvError(_) | StatusUpdate::InteractiveManagement(_) => None,
    }
}

/// CTAP2 lets a key leave out the credential when the allow list had a single entry, and
/// authenticator-rs passes that on: `only_allowed` is that entry.
#[cfg(not(windows))]
fn outcome(
    result: authenticator::Result<SignResult>,
    client_data: &ClientDataJson,
    only_allowed: Option<Vec<u8>>,
) -> HookResult<Assertion> {
    let result = result.map_err(sign_error)?;
    let credential_id = result
        .assertion
        .credentials
        .map(|credential| credential.id)
        .or(only_allowed)
        .ok_or_else(|| HookError::Failed("The security key did not name its key".to_owned()))?;
    Ok(Assertion {
        credential_id,
        authenticator_data: result.assertion.auth_data.to_vec(),
        client_data_json: client_data.as_bytes().to_vec(),
        signature: result.assertion.signature,
        user_handle: result.assertion.user.map(|user| user.id),
        appid_used: result.extensions.app_id,
    })
}

#[cfg(not(windows))]
fn sign_error(error: AuthenticatorError) -> HookError {
    let text = match error {
        AuthenticatorError::CancelledByUser => return HookError::Cancelled,
        AuthenticatorError::U2FToken(U2FTokenError::NotAllowed) => {
            "No registered security key answered in time"
        }
        AuthenticatorError::U2FToken(U2FTokenError::InvalidState) => {
            "This security key is not registered for this account"
        }
        AuthenticatorError::PinError(error) => return pin_error(&error),
        other => {
            tracing::warn!(error = %other, "security key failed");
            "The security key could not be used"
        }
    };
    HookError::Failed(text.to_owned())
}

#[cfg(not(windows))]
fn pin_error(error: &PinError) -> HookError {
    let text = match error {
        PinError::PinBlocked => "The security key's PIN is blocked: reset the key to use it again",
        PinError::PinAuthBlocked => "Too many wrong PINs: unplug the key and plug it in again",
        PinError::UvBlocked => "Fingerprint checks are blocked on this key: use its PIN",
        PinError::PinIsTooShort => "That PIN is too short",
        PinError::PinIsTooLong(_) => "That PIN is too long",
        _ => "The security key refused the PIN",
    };
    HookError::Failed(text.to_owned())
}

#[cfg(not(windows))]
fn platform_error(error: &AuthenticatorError) -> HookError {
    tracing::warn!(%error, "security key access failed");
    HookError::Unavailable("Security key access")
}

#[cfg(all(test, not(windows)))]
mod finish_tests {
    use std::sync::{Arc, Mutex, mpsc::channel};

    use authenticator::Pin;

    use super::{Finish, PinSlot, Source};
    use crate::hooks::{HookError, KeyEvent};

    fn finish() -> (
        Arc<Finish>,
        tokio::sync::mpsc::UnboundedReceiver<KeyEvent>,
        PinSlot,
    ) {
        let (events, received) = tokio::sync::mpsc::unbounded_channel();
        let pin = PinSlot::default();
        (Arc::new(Finish::new(events, pin.clone())), received, pin)
    }

    fn record_stop(finish: &Finish, stopped: &Arc<Mutex<Vec<Source>>>, owner: Source) {
        let stopped = Arc::clone(stopped);
        finish.on_done(owner, move || {
            stopped.lock().expect("stopped").push(owner);
        });
    }

    #[test]
    fn the_first_answer_wins_and_stops_the_other_transports() {
        let (finish, mut received, _) = finish();
        let stopped = Arc::new(Mutex::new(Vec::new()));
        for owner in [Source::Usb, Source::Nfc, Source::Bluetooth] {
            record_stop(&finish, &stopped, owner);
        }

        finish.done(Source::Nfc, Err(HookError::Cancelled));
        finish.done(Source::Usb, Err(HookError::Failed("late".to_owned())));

        assert!(matches!(
            received.try_recv(),
            Ok(KeyEvent::Done(Err(HookError::Cancelled)))
        ));
        assert!(received.try_recv().is_err(), "a single answer");
        assert_eq!(
            *stopped.lock().expect("stopped"),
            [Source::Usb, Source::Bluetooth]
        );
        assert!(finish.is_done());
    }

    #[test]
    fn a_transport_that_starts_after_the_answer_is_stopped_at_once() {
        let (finish, _received, _) = finish();
        finish.done(Source::Usb, Err(HookError::Cancelled));
        let stopped = Arc::new(Mutex::new(Vec::new()));
        record_stop(&finish, &stopped, Source::Bluetooth);
        assert_eq!(*stopped.lock().expect("stopped"), [Source::Bluetooth]);
    }

    #[test]
    fn an_answer_cancels_a_pending_pin_request_and_refuses_later_ones() {
        let (finish, _received, pin) = finish();
        let (pending, waiting) = channel::<Pin>();
        pin.wait(pending);

        finish.done(Source::Nfc, Err(HookError::Cancelled));
        assert!(
            waiting.recv().is_err(),
            "the waiting transport sees a cancel"
        );

        let (late, late_waiting) = channel::<Pin>();
        pin.wait(late);
        assert!(
            late_waiting.recv().is_err(),
            "a later request is refused at once"
        );
        assert!(pin.take().is_none());
    }
}

#[cfg(test)]
mod relying_party_tests {
    use serde_json::json;
    use vk_webauthn::RequestOptions;

    use super::{app_id, relying_party};

    const ORIGIN: &str = "https://vault.example.com";

    fn options(rp_id: Option<&str>, appid: Option<&str>) -> RequestOptions {
        RequestOptions::from_json(&json!({
            "challenge": "AAAA",
            "rpId": rp_id,
            "extensions": {"appid": appid},
        }))
        .expect("options")
    }

    #[test]
    fn the_server_host_and_its_parent_domains_are_accepted() {
        for rp_id in ["vault.example.com", "example.com", "Example.COM."] {
            assert!(
                relying_party(&options(Some(rp_id), None), ORIGIN).is_ok(),
                "{rp_id}"
            );
        }
        assert_eq!(
            relying_party(&options(None, None), ORIGIN).expect("default"),
            "vault.example.com"
        );
    }

    #[test]
    fn another_site_or_a_public_suffix_is_refused() {
        for rp_id in [
            "accounts.google.com",
            "ample.com",
            "com",
            "other.vault.example.com",
        ] {
            let error = relying_party(&options(Some(rp_id), None), ORIGIN)
                .expect_err(rp_id)
                .to_string();
            assert_eq!(
                error,
                "The server asked the security key to sign in to another site, not vault.example.com",
                "{rp_id}"
            );
        }
    }

    #[test]
    fn a_server_reached_by_address_may_name_itself() {
        let origin = "https://192.168.1.10:8443";
        assert!(relying_party(&options(Some("192.168.1.10"), None), origin).is_ok());
        assert!(relying_party(&options(Some("10.0.0.1"), None), origin).is_err());
    }

    #[test]
    fn the_appid_must_be_https_on_the_server_domain() {
        for own in [
            "https://vault.example.com/app-id.json",
            "https://example.com/app-id.json",
        ] {
            assert_eq!(
                app_id(&options(None, Some(own)), ORIGIN).expect(own),
                Some(own.to_owned())
            );
        }
        assert_eq!(app_id(&options(None, None), ORIGIN).expect("none"), None);
        for foreign in [
            "https://www.google.com/app-id.json",
            "http://vault.example.com/app-id.json",
            "not a url",
        ] {
            assert!(
                app_id(&options(None, Some(foreign)), ORIGIN).is_err(),
                "{foreign}"
            );
        }
    }

    #[test]
    fn a_local_http_server_may_use_an_http_appid_on_its_own_host() {
        let local = "http://localhost:8080";
        let own = "http://localhost:8080/app-id.json";
        assert_eq!(
            app_id(&options(None, Some(own)), local).expect("local http"),
            Some(own.to_owned())
        );
        assert!(
            app_id(
                &options(None, Some("http://other.local/app-id.json")),
                local
            )
            .is_err()
        );
    }
}
