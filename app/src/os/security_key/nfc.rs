//! Security keys held to an NFC reader, through PC/SC: pcsc-lite loaded at run time on Linux (the
//! binary links no libpcsclite, so without it or a running pcscd there is simply no NFC) and the
//! system PCSC framework on macOS. Only contactless cards are used: the CCID interface a USB key
//! may also show (a YubiKey does) would otherwise race its HID interface for the same touch.
//!
//! Framing (CTAP 2.1 §11.3): the FIDO applet is selected by its AID, requests go as short APDUs
//! with ISO 7816-4 command chaining, long answers come back through `61xx` and GET RESPONSE, and
//! `9100` means the key is still working (NFCCTAP_GETRESPONSE).

use std::{io, sync::atomic::AtomicBool, thread, time::Duration};

use super::{KeyRequest, Source, link};

const FIDO_AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01];
/// How often the readers are checked for a card.
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// How long to wait before asking a busy key again.
const BUSY_INTERVAL: Duration = Duration::from_millis(100);
const SHORT_MAX: usize = 255;
const CLA_CHAIN: u8 = 0x10;
const INS_SELECT: u8 = 0xA4;
const INS_GET_RESPONSE: u8 = 0xC0;
const INS_NFCCTAP_MSG: u8 = 0x10;
const INS_NFCCTAP_GETRESPONSE: u8 = 0x11;
/// P1 of NFCCTAP_MSG: this client sends NFCCTAP_GETRESPONSE after a `9100`.
const P1_GETRESPONSE_SUPPORTED: u8 = 0x80;
/// NFCCTAP_GETRESPONSE with P1 11: stop the request the key is working on.
const NFCCTAP_CANCEL: [u8; 4] = [0x80, INS_NFCCTAP_GETRESPONSE, 0x11, 0x00];
const SW_NO_ERROR: [u8; 2] = [0x90, 0x00];
const SW_STILL_WORKING: [u8; 2] = [0x91, 0x00];
const SW1_MORE_DATA: u8 = 0x61;

pub(super) fn search(request: &KeyRequest, alive: &AtomicBool) {
    let Some(context) = pcsc::Context::establish() else {
        return;
    };
    while request.wanted(alive) {
        for reader in context.readers() {
            let Some(mut card) = context.connect_contactless(&reader) else {
                continue;
            };
            if select_fido(&mut card, &|| request.wanted(alive)) {
                tracing::debug!(?reader, "security key on the NFC reader");
                link::sign_with(NfcLink { card }, Source::Nfc, request, alive);
                return;
            }
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// One APDU out, the response data and status word back.
pub(super) trait Card {
    fn transmit(&mut self, apdu: &[u8]) -> io::Result<Vec<u8>>;
}

struct NfcLink<C> {
    card: C,
}

impl<C: Card> link::FrameLink for NfcLink<C> {
    fn cbor(&mut self, request: &[u8], alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
        let header = [0x80, INS_NFCCTAP_MSG, P1_GETRESPONSE_SUPPORTED, 0x00];
        let (mut body, mut status) = exchange(&mut self.card, header, request)?;
        while status == SW_STILL_WORKING {
            if !alive() {
                // The key answers the cancel with an error nobody waits for.
                let _ = self.card.transmit(&NFCCTAP_CANCEL);
                return Err(io::ErrorKind::Interrupted.into());
            }
            thread::sleep(BUSY_INTERVAL);
            (body, status) = exchange(&mut self.card, [0x80, INS_NFCCTAP_GETRESPONSE, 0, 0], &[])?;
        }
        if status == SW_NO_ERROR {
            Ok(body)
        } else {
            Err(io::Error::other(format!(
                "the key answered status {:02X}{:02X}",
                status[0], status[1]
            )))
        }
    }

    fn u2f(
        &mut self,
        ins: u8,
        p1: u8,
        data: &[u8],
        _alive: &dyn Fn() -> bool,
    ) -> io::Result<Vec<u8>> {
        let (mut body, status) = exchange(&mut self.card, [0x00, ins, p1, 0x00], data)?;
        body.extend(status);
        Ok(body)
    }

    fn offers_ctap2(&self) -> bool {
        // "U2F_V2" may still speak CTAP2 as well; GetInfo tells.
        true
    }
}

fn select_fido(card: &mut impl Card, alive: &dyn Fn() -> bool) -> bool {
    if !alive() {
        return false;
    }
    match exchange(card, [0x00, INS_SELECT, 0x04, 0x00], &FIDO_AID) {
        Ok((_, SW_NO_ERROR)) => true,
        Ok((_, status)) => {
            tracing::debug!(?status, "the card on the NFC reader has no FIDO applet");
            false
        }
        Err(error) => {
            tracing::debug!(%error, "NFC card left before it was selected");
            false
        }
    }
}

/// Sends one command, chained in short APDUs, and gathers the whole answer.
fn exchange(card: &mut impl Card, header: [u8; 4], data: &[u8]) -> io::Result<(Vec<u8>, [u8; 2])> {
    let [cla, ins, p1, p2] = header;
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(SHORT_MAX).collect()
    };
    let mut response = Vec::new();
    for (index, chunk) in chunks.iter().enumerate() {
        let last = index + 1 == chunks.len();
        let mut apdu = vec![if last { cla } else { cla | CLA_CHAIN }, ins, p1, p2];
        if !chunk.is_empty() {
            apdu.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            apdu.extend_from_slice(chunk);
        }
        if last {
            // Le 00: up to 256 bytes, the rest through GET RESPONSE.
            apdu.push(0x00);
        }
        response = card.transmit(&apdu)?;
        if !last {
            let (_, status) = split_status(&response)?;
            if status != SW_NO_ERROR {
                return Ok((Vec::new(), status));
            }
        }
    }
    let mut body = Vec::new();
    loop {
        let (data, status) = split_status(&response)?;
        body.extend_from_slice(data);
        match status {
            [SW1_MORE_DATA, remaining] => {
                // ISO 7816-4 GET RESPONSE is class 00 whatever the command's class was.
                response = card.transmit(&[0x00, INS_GET_RESPONSE, 0x00, 0x00, remaining])?;
            }
            _ => return Ok((body, status)),
        }
    }
}

fn split_status(response: &[u8]) -> io::Result<(&[u8], [u8; 2])> {
    match response {
        [body @ .., sw1, sw2] => Ok((body, [*sw1, *sw2])),
        _ => Err(io::Error::other("the card answered without a status word")),
    }
}

/// PC/SC Part 3 has a contactless reader report a card as `3B 8n 80 01 …`.
fn is_contactless(atr: &[u8]) -> bool {
    matches!(atr, [0x3B, t0, 0x80, 0x01, ..] if t0 & 0xF0 == 0x80)
}

/// The few PC/SC calls the search needs, resolved from the library at run time.
mod pcsc {
    use std::{
        ffi::{CStr, CString, c_char, c_void},
        io,
        sync::Arc,
    };

    use libloading::Library;

    #[cfg(target_os = "macos")]
    mod types {
        pub type Dword = u32;
        pub type Long = i32;
        pub type Handle = i32;
        pub const LIBRARY: &str = "/System/Library/Frameworks/PCSC.framework/PCSC";
    }
    #[cfg(not(target_os = "macos"))]
    mod types {
        pub type Dword = std::ffi::c_ulong;
        pub type Long = std::ffi::c_long;
        pub type Handle = std::ffi::c_long;
        pub const LIBRARY: &str = "libpcsclite.so.1";
    }
    use types::{Dword, Handle, LIBRARY, Long};

    const SCOPE_USER: Dword = 0;
    const SHARE_SHARED: Dword = 2;
    const PROTOCOL_T0: Dword = 1;
    const PROTOCOL_T1: Dword = 2;
    const LEAVE_CARD: Dword = 0;
    const SUCCESS: Long = 0;
    const MAX_ATR: usize = 33;
    const MAX_READER_NAME: usize = 256;
    const RECEIVE_BUFFER: usize = 258;

    #[repr(C)]
    struct IoRequest {
        protocol: Dword,
        pci_length: Dword,
    }

    type EstablishContext =
        unsafe extern "C" fn(Dword, *const c_void, *const c_void, *mut Handle) -> Long;
    type ReleaseContext = unsafe extern "C" fn(Handle) -> Long;
    type ListReaders = unsafe extern "C" fn(Handle, *const c_char, *mut c_char, *mut Dword) -> Long;
    type Connect =
        unsafe extern "C" fn(Handle, *const c_char, Dword, Dword, *mut Handle, *mut Dword) -> Long;
    type Disconnect = unsafe extern "C" fn(Handle, Dword) -> Long;
    type Status = unsafe extern "C" fn(
        Handle,
        *mut c_char,
        *mut Dword,
        *mut Dword,
        *mut Dword,
        *mut u8,
        *mut Dword,
    ) -> Long;
    type Transmit = unsafe extern "C" fn(
        Handle,
        *const IoRequest,
        *const u8,
        Dword,
        *mut IoRequest,
        *mut u8,
        *mut Dword,
    ) -> Long;

    struct Api {
        establish: EstablishContext,
        release: ReleaseContext,
        list: ListReaders,
        connect: Connect,
        disconnect: Disconnect,
        status: Status,
        transmit: Transmit,
        /// Keeps the functions above loaded.
        _library: Library,
    }

    impl Api {
        fn load() -> Option<Self> {
            // SAFETY: the system's PC/SC client library; its initializers are as trusted as those
            // of any library the binary links.
            let library = match unsafe { Library::new(LIBRARY) } {
                Ok(library) => library,
                Err(error) => {
                    tracing::debug!(%error, "no PC/SC library, so no NFC security keys");
                    return None;
                }
            };
            // SAFETY: each type matches the PC/SC declaration of that name; the pointers stay
            // valid while `_library` is held, which outlives every call through them.
            unsafe {
                Some(Self {
                    establish: *library.get(b"SCardEstablishContext\0").ok()?,
                    release: *library.get(b"SCardReleaseContext\0").ok()?,
                    list: *library.get(b"SCardListReaders\0").ok()?,
                    connect: *library.get(b"SCardConnect\0").ok()?,
                    disconnect: *library.get(b"SCardDisconnect\0").ok()?,
                    status: *library.get(b"SCardStatus\0").ok()?,
                    transmit: *library.get(b"SCardTransmit\0").ok()?,
                    _library: library,
                })
            }
        }
    }

    pub(super) struct Context {
        api: Arc<Api>,
        handle: Handle,
    }

    impl Context {
        pub(super) fn establish() -> Option<Self> {
            let api = Arc::new(Api::load()?);
            let mut handle: Handle = 0;
            // SAFETY: the out pointer is valid for the call; the reserved pointers may be null.
            let result = unsafe {
                (api.establish)(
                    SCOPE_USER,
                    std::ptr::null(),
                    std::ptr::null(),
                    &raw mut handle,
                )
            };
            if result != SUCCESS {
                tracing::debug!(code = result, "no PC/SC service, so no NFC security keys");
                return None;
            }
            Some(Self { api, handle })
        }

        pub(super) fn readers(&self) -> Vec<CString> {
            let mut length: Dword = 0;
            // SAFETY: a null buffer asks for the length only.
            let result = unsafe {
                (self.api.list)(
                    self.handle,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    &raw mut length,
                )
            };
            if result != SUCCESS || length == 0 {
                return Vec::new();
            }
            let mut names = vec![0_u8; usize::try_from(length).unwrap_or(0)];
            // SAFETY: `names` holds `length` bytes, as the call was told.
            let result = unsafe {
                (self.api.list)(
                    self.handle,
                    std::ptr::null(),
                    names.as_mut_ptr().cast(),
                    &raw mut length,
                )
            };
            if result != SUCCESS {
                return Vec::new();
            }
            // A multi-string: names separated by NUL, ended by an empty one.
            names
                .split(|byte| *byte == 0)
                .filter(|name| !name.is_empty())
                .filter_map(|name| CString::new(name).ok())
                .collect()
        }

        /// The card on `reader`, when there is one and it came in contactless.
        pub(super) fn connect_contactless(&self, reader: &CStr) -> Option<Card> {
            let mut handle: Handle = 0;
            let mut protocol: Dword = 0;
            // SAFETY: `reader` is NUL-terminated; the out pointers are valid for the call.
            let result = unsafe {
                (self.api.connect)(
                    self.handle,
                    reader.as_ptr(),
                    SHARE_SHARED,
                    PROTOCOL_T0 | PROTOCOL_T1,
                    &raw mut handle,
                    &raw mut protocol,
                )
            };
            if result != SUCCESS {
                return None;
            }
            let card = Card {
                api: Arc::clone(&self.api),
                handle,
                protocol,
            };
            super::is_contactless(&card.atr()).then_some(card)
        }
    }

    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: the context came from SCardEstablishContext and is released once.
            unsafe { (self.api.release)(self.handle) };
        }
    }

    pub(super) struct Card {
        api: Arc<Api>,
        handle: Handle,
        protocol: Dword,
    }

    impl Card {
        fn atr(&self) -> Vec<u8> {
            let mut reader = [0 as c_char; MAX_READER_NAME];
            let mut reader_length = Dword::try_from(MAX_READER_NAME).unwrap_or(0);
            let mut state: Dword = 0;
            let mut protocol: Dword = 0;
            let mut atr = [0_u8; MAX_ATR];
            let mut atr_length = Dword::try_from(MAX_ATR).unwrap_or(0);
            // SAFETY: every buffer is as long as the length passed with it.
            let result = unsafe {
                (self.api.status)(
                    self.handle,
                    reader.as_mut_ptr(),
                    &raw mut reader_length,
                    &raw mut state,
                    &raw mut protocol,
                    atr.as_mut_ptr(),
                    &raw mut atr_length,
                )
            };
            if result != SUCCESS {
                return Vec::new();
            }
            let length = usize::try_from(atr_length).unwrap_or(0).min(MAX_ATR);
            atr[..length].to_vec()
        }
    }

    impl super::Card for Card {
        fn transmit(&mut self, apdu: &[u8]) -> io::Result<Vec<u8>> {
            let send = IoRequest {
                protocol: self.protocol,
                pci_length: Dword::try_from(size_of::<IoRequest>()).unwrap_or(0),
            };
            let mut response = vec![0_u8; RECEIVE_BUFFER];
            let mut length = Dword::try_from(RECEIVE_BUFFER).unwrap_or(0);
            let send_length =
                Dword::try_from(apdu.len()).map_err(|_| io::Error::other("APDU too long"))?;
            // SAFETY: `apdu` and `response` are valid for the lengths passed; the receive PCI
            // may be null.
            let result = unsafe {
                (self.api.transmit)(
                    self.handle,
                    &raw const send,
                    apdu.as_ptr(),
                    send_length,
                    std::ptr::null_mut(),
                    response.as_mut_ptr(),
                    &raw mut length,
                )
            };
            if result != SUCCESS {
                return Err(io::Error::other(format!(
                    "PC/SC transmit failed: {result:#x}"
                )));
            }
            response.truncate(usize::try_from(length).unwrap_or(0));
            Ok(response)
        }
    }

    impl Drop for Card {
        fn drop(&mut self) {
            // SAFETY: the handle came from SCardConnect and is disconnected once.
            unsafe { (self.api.disconnect)(self.handle, LEAVE_CARD) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::{link::FrameLink, *};

    #[derive(Default)]
    struct ScriptedCard {
        answers: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl Card for ScriptedCard {
        fn transmit(&mut self, apdu: &[u8]) -> io::Result<Vec<u8>> {
            self.sent.push(apdu.to_vec());
            self.answers
                .pop_front()
                .ok_or_else(|| io::Error::other("no scripted answer"))
        }
    }

    fn card(answers: impl IntoIterator<Item = Vec<u8>>) -> ScriptedCard {
        ScriptedCard {
            answers: answers.into_iter().collect(),
            sent: Vec::new(),
        }
    }

    /// The chaining example of CTAP 2.1 §11.3.6: a request over 255 bytes goes in two short
    /// APDUs, the first with CLA 90; the answer comes in two parts through `61xx`.
    #[test]
    fn long_ctap2_requests_are_chained_and_long_answers_gathered() {
        let request: Vec<u8> = (0..300_u16).map(|n| (n % 251) as u8).collect();
        let mut link = NfcLink {
            card: card([
                vec![0x90, 0x00],
                vec![0x00, 0xA1, 0x61, 0x02],
                vec![0x01, 0x02, 0x90, 0x00],
            ]),
        };
        let answer = link.cbor(&request, &|| true).expect("answer");
        assert_eq!(answer, [0x00, 0xA1, 0x01, 0x02]);
        let sent = &link.card.sent;
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0][..5], [0x90, 0x10, 0x80, 0x00, 0xFF]);
        assert_eq!(sent[0][5..], request[..255]);
        assert_eq!(sent[1][..5], [0x80, 0x10, 0x80, 0x00, 45]);
        assert_eq!(sent[1][5..50], request[255..]);
        assert_eq!(sent[1][50..], [0x00], "Le");
        assert_eq!(
            sent[2],
            [0x00, 0xC0, 0x00, 0x00, 0x02],
            "GET RESPONSE is class 00"
        );
    }

    #[test]
    fn a_busy_key_is_asked_again_with_nfcctap_getresponse() {
        let mut link = NfcLink {
            card: card([
                vec![0x01, 0x91, 0x00],
                vec![0x02, 0x91, 0x00],
                vec![0x00, 0x90, 0x00],
            ]),
        };
        assert_eq!(link.cbor(&[0x04], &|| true).expect("answer"), [0x00]);
        assert_eq!(
            link.card.sent,
            [
                vec![0x80, 0x10, 0x80, 0x00, 0x01, 0x04, 0x00],
                vec![0x80, 0x11, 0x00, 0x00, 0x00],
                vec![0x80, 0x11, 0x00, 0x00, 0x00],
            ]
        );
    }

    #[test]
    fn a_cancel_stops_waiting_for_a_busy_key() {
        let mut link = NfcLink {
            card: card([vec![0x91, 0x00], vec![0x6F, 0x00]]),
        };
        let error = link.cbor(&[0x02], &|| false).expect_err("cancelled");
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(link.card.sent.last(), Some(&vec![0x80, 0x11, 0x11, 0x00]));
    }

    #[test]
    fn ctap2_errors_at_the_apdu_level_fail() {
        let mut link = NfcLink {
            card: card([vec![0x6A, 0x80]]),
        };
        assert!(link.cbor(&[0x02], &|| true).is_err());
    }

    #[test]
    fn u2f_requests_use_class_00_and_return_the_status_word() {
        let data = vec![0x11; 300];
        let mut link = NfcLink {
            card: card([
                vec![0x90, 0x00],
                vec![0xAA, 0x61, 0x01],
                vec![0xBB, 0x69, 0x85],
            ]),
        };
        let answer = link.u2f(0x02, 0x07, &data, &|| true).expect("answer");
        assert_eq!(answer, [0xAA, 0xBB, 0x69, 0x85]);
        assert_eq!(link.card.sent[0][..5], [0x10, 0x02, 0x07, 0x00, 0xFF]);
        assert_eq!(link.card.sent[1][..5], [0x00, 0x02, 0x07, 0x00, 45]);
        assert_eq!(link.card.sent[2], [0x00, 0xC0, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn a_chained_part_the_key_refuses_ends_the_command() {
        let mut link = NfcLink {
            card: card([vec![0x6A, 0x80]]),
        };
        let answer = link.u2f(0x02, 0x03, &[0; 300], &|| true).expect("answer");
        assert_eq!(answer, [0x6A, 0x80]);
        assert_eq!(link.card.sent.len(), 1);
    }

    #[test]
    fn the_fido_applet_is_selected_by_its_aid() {
        let mut key = card([b"U2F_V2\x90\x00".to_vec()]);
        assert!(select_fido(&mut key, &|| true));
        assert_eq!(
            key.sent,
            [vec![
                0x00, 0xA4, 0x04, 0x00, 0x08, 0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01, 0x00
            ]]
        );
        let mut transit_card = card([vec![0x6A, 0x82]]);
        assert!(!select_fido(&mut transit_card, &|| true));
    }

    #[test]
    fn only_contactless_atrs_are_used() {
        // A YubiKey 5 NFC on an ACR122U, and the same key's own USB CCID interface.
        assert!(is_contactless(&[
            0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x68
        ]));
        assert!(is_contactless(&[0x3B, 0x8C, 0x80, 0x01, 0x59]));
        assert!(!is_contactless(&[
            0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21, 0xC0,
            0x57, 0x59, 0x75, 0x62, 0x69, 0x4B, 0x65, 0x79, 0x40
        ]));
        assert!(!is_contactless(&[]));
    }
}
