//! Paired Bluetooth security keys (CTAP 2.1 §11.4), searched only when the user asks: the
//! platform opens the key's FIDO service (`linux.rs`: BlueZ, `macos.rs`: CoreBluetooth) and
//! this module frames the messages. The key must be paired in the system's Bluetooth settings
//! first; the FIDO service refuses unencrypted links.

use std::{io, sync::atomic::AtomicBool, time::Duration};

use super::{KeyRequest, Source, link};
use crate::hooks::HookError;

#[cfg(target_os = "linux")]
#[path = "ble/linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "ble/macos.rs"]
mod platform;

pub(super) const FIDO_SERVICE: &str = "0000fffd-0000-1000-8000-00805f9b34fb";
pub(super) const CONTROL_POINT: &str = "f1d0fff1-deaa-ecee-b42f-c9ba7ed623bb";
pub(super) const STATUS: &str = "f1d0fff2-deaa-ecee-b42f-c9ba7ed623bb";
pub(super) const CONTROL_POINT_LENGTH: &str = "f1d0fff3-deaa-ecee-b42f-c9ba7ed623bb";
pub(super) const SERVICE_REVISION_BITFIELD: &str = "f1d0fff4-deaa-ecee-b42f-c9ba7ed623bb";

const CMD_KEEPALIVE: u8 = 0x82;
const CMD_MSG: u8 = 0x83;
const CMD_CANCEL: u8 = 0xBE;
const CMD_ERROR: u8 = 0xBF;
const REVISION_FIDO2: u8 = 0x20;
const REVISION_U2F_1_2: u8 = 0x40;
const REVISION_U2F_1_1: u8 = 0x80;
/// fidoControlPointLength is 20 to 512.
const MIN_WRITE: usize = 20;
/// How long one wait for a notification lasts before the cancel flag is looked at again.
const NOTIFICATION_WAIT: Duration = Duration::from_millis(250);

/// The FIDO service of one connected key.
pub(super) trait Gatt {
    /// Largest write the key takes (fidoControlPointLength).
    fn max_write(&self) -> usize;
    /// One write to fidoControlPoint.
    fn write(&mut self, fragment: &[u8]) -> io::Result<()>;
    /// The next fidoStatus notification, or `None` after `wait`.
    fn notification(&mut self, wait: Duration) -> io::Result<Option<Vec<u8>>>;
}

pub(super) fn search(request: &KeyRequest, alive: &AtomicBool) {
    match platform::open(&|| request.wanted(alive)) {
        Ok(Some((gatt, revision))) => {
            let link = BleLink {
                gatt,
                ctap2: revision == Some(REVISION_FIDO2),
            };
            link::sign_with(link, Source::Bluetooth, request, alive);
        }
        Ok(None) => {}
        Err(text) => request
            .finish
            .done(Source::Bluetooth, Err(HookError::Failed(text.into()))),
    }
}

/// The revision to write to fidoServiceRevisionBitfield, preferring FIDO2; `None` for a key
/// without that characteristic or with no revision this client speaks (U2F 1.0 only).
pub(super) fn choose_revision(bitfield: Option<&[u8]>) -> Option<u8> {
    let first = *bitfield?.first()?;
    [REVISION_FIDO2, REVISION_U2F_1_2, REVISION_U2F_1_1]
        .into_iter()
        .find(|revision| first & revision != 0)
}

struct BleLink<G> {
    gatt: G,
    ctap2: bool,
}

impl<G: Gatt> BleLink<G> {
    fn exchange(&mut self, message: &[u8], alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
        for fragment in fragments(CMD_MSG, message, self.gatt.max_write())? {
            self.gatt.write(&fragment)?;
        }
        let mut frame: Option<Frame> = None;
        loop {
            if !alive() {
                // The key answers the cancelled request with an error nobody waits for.
                let _ = self.gatt.write(&[CMD_CANCEL, 0, 0]);
                return Err(io::ErrorKind::Interrupted.into());
            }
            let Some(notification) = self.gatt.notification(NOTIFICATION_WAIT)? else {
                continue;
            };
            let complete = match frame.as_mut() {
                None => frame.insert(Frame::start(&notification)?).is_complete(),
                Some(started) => started.continue_with(&notification)?,
            };
            if !complete {
                continue;
            }
            let Some(Frame { command, data, .. }) = frame.take() else {
                continue;
            };
            match command {
                CMD_KEEPALIVE => {}
                CMD_MSG => return Ok(data),
                CMD_ERROR => {
                    return Err(io::Error::other(format!(
                        "the Bluetooth key reported error {data:02X?}"
                    )));
                }
                other => {
                    return Err(io::Error::other(format!(
                        "unexpected Bluetooth frame {other:#04x}"
                    )));
                }
            }
        }
    }
}

impl<G: Gatt> link::FrameLink for BleLink<G> {
    fn cbor(&mut self, request: &[u8], alive: &dyn Fn() -> bool) -> io::Result<Vec<u8>> {
        self.exchange(request, alive)
    }

    /// U2F over Bluetooth carries the raw message: an extended-length APDU.
    fn u2f(
        &mut self,
        ins: u8,
        p1: u8,
        data: &[u8],
        alive: &dyn Fn() -> bool,
    ) -> io::Result<Vec<u8>> {
        let length =
            u16::try_from(data.len()).map_err(|_| io::Error::other("U2F request too long"))?;
        let mut apdu = vec![0x00, ins, p1, 0x00, 0x00];
        apdu.extend(length.to_be_bytes());
        apdu.extend_from_slice(data);
        apdu.extend([0x00, 0x00]);
        self.exchange(&apdu, alive)
    }

    fn offers_ctap2(&self) -> bool {
        self.ctap2
    }
}

/// A response frame being put together from notifications.
struct Frame {
    command: u8,
    length: usize,
    data: Vec<u8>,
    next_sequence: u8,
}

impl Frame {
    fn start(fragment: &[u8]) -> io::Result<Self> {
        let [command, high, low, data @ ..] = fragment else {
            return Err(io::Error::other("short Bluetooth fragment"));
        };
        if command & 0x80 == 0 {
            return Err(io::Error::other("Bluetooth frame without a start"));
        }
        Ok(Self {
            command: *command,
            length: usize::from(u16::from_be_bytes([*high, *low])),
            data: data.to_vec(),
            next_sequence: 0,
        })
    }

    /// Adds a continuation fragment; whether the frame is complete.
    fn continue_with(&mut self, fragment: &[u8]) -> io::Result<bool> {
        let [sequence, data @ ..] = fragment else {
            return Err(io::Error::other("empty Bluetooth fragment"));
        };
        if *sequence != self.next_sequence {
            return Err(io::Error::other("Bluetooth fragment out of sequence"));
        }
        self.next_sequence = (self.next_sequence + 1) & 0x7F;
        self.data.extend_from_slice(data);
        Ok(self.is_complete())
    }

    fn is_complete(&mut self) -> bool {
        if self.data.len() < self.length {
            return false;
        }
        self.data.truncate(self.length);
        true
    }
}

/// An initialization fragment (command, length) and continuation fragments (sequence 0–0x7F).
fn fragments(command: u8, message: &[u8], max_write: usize) -> io::Result<Vec<Vec<u8>>> {
    let length =
        u16::try_from(message.len()).map_err(|_| io::Error::other("Bluetooth message too long"))?;
    let max_write = max_write.max(MIN_WRITE);
    let (head, rest) = message.split_at(message.len().min(max_write - 3));
    let mut first = vec![command];
    first.extend(length.to_be_bytes());
    first.extend_from_slice(head);
    let mut fragments = vec![first];
    for (sequence, chunk) in (0..=0x7F_u8).cycle().zip(rest.chunks(max_write - 1)) {
        let mut fragment = vec![sequence];
        fragment.extend_from_slice(chunk);
        fragments.push(fragment);
    }
    Ok(fragments)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::{link::FrameLink, *};

    #[derive(Default)]
    struct ScriptedGatt {
        max_write: usize,
        written: Vec<Vec<u8>>,
        notifications: VecDeque<Option<Vec<u8>>>,
    }

    impl Gatt for ScriptedGatt {
        fn max_write(&self) -> usize {
            self.max_write
        }

        fn write(&mut self, fragment: &[u8]) -> io::Result<()> {
            assert!(fragment.len() <= self.max_write.max(MIN_WRITE));
            self.written.push(fragment.to_vec());
            Ok(())
        }

        fn notification(&mut self, _wait: Duration) -> io::Result<Option<Vec<u8>>> {
            Ok(self.notifications.pop_front().unwrap_or(None))
        }
    }

    fn link(
        max_write: usize,
        notifications: impl IntoIterator<Item = Option<Vec<u8>>>,
    ) -> BleLink<ScriptedGatt> {
        BleLink {
            gatt: ScriptedGatt {
                max_write,
                written: Vec::new(),
                notifications: notifications.into_iter().collect(),
            },
            ctap2: true,
        }
    }

    #[test]
    fn a_request_is_split_into_an_initialization_and_continuation_fragments() {
        let message: Vec<u8> = (0..50).collect();
        let fragments = fragments(CMD_MSG, &message, 20).expect("fragments");
        assert_eq!(fragments.len(), 3);
        assert_eq!(fragments[0][..3], [CMD_MSG, 0x00, 50]);
        assert_eq!(fragments[0][3..], message[..17]);
        assert_eq!(fragments[1][0], 0);
        assert_eq!(fragments[1][1..], message[17..36]);
        assert_eq!(fragments[2][0], 1);
        assert_eq!(fragments[2][1..], message[36..]);
    }

    #[test]
    fn sequence_numbers_wrap_after_0x7f() {
        let message = vec![0xAB; 17 + 19 * 130];
        let fragments = fragments(CMD_MSG, &message, 20).expect("fragments");
        let sequences: Vec<u8> = fragments[1..].iter().map(|fragment| fragment[0]).collect();
        assert_eq!(sequences[127], 0x7F);
        assert_eq!(sequences[128], 0x00);
    }

    #[test]
    fn keepalives_are_skipped_and_a_split_answer_is_put_together() {
        let mut link = link(
            20,
            [
                None,
                Some(vec![CMD_KEEPALIVE, 0x00, 0x01, 0x01]),
                Some(vec![CMD_KEEPALIVE, 0x00, 0x01, 0x02]),
                Some(vec![CMD_MSG, 0x00, 0x05, 0x00, 0xA1]),
                Some(vec![0x00, 0x01, 0x02, 0x03]),
            ],
        );
        let answer = link.cbor(&[0x02, 0xA0], &|| true).expect("answer");
        assert_eq!(answer, [0x00, 0xA1, 0x01, 0x02, 0x03]);
        assert_eq!(link.gatt.written, [vec![CMD_MSG, 0x00, 0x02, 0x02, 0xA0]]);
    }

    #[test]
    fn an_error_frame_and_a_lost_fragment_fail() {
        let mut errors = link(20, [Some(vec![CMD_ERROR, 0x00, 0x01, 0x06])]);
        assert!(errors.cbor(&[0x04], &|| true).is_err());

        let mut out_of_sequence = link(
            20,
            [
                Some(vec![CMD_MSG, 0x00, 0x05, 0x00]),
                Some(vec![0x01, 0x00]),
            ],
        );
        assert!(out_of_sequence.cbor(&[0x04], &|| true).is_err());
    }

    #[test]
    fn a_cancel_is_written_to_the_key() {
        let mut link = link(20, [Some(vec![CMD_KEEPALIVE, 0x00, 0x01, 0x02])]);
        let error = link.cbor(&[0x02], &|| false).expect_err("cancelled");
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(link.gatt.written.last(), Some(&vec![CMD_CANCEL, 0, 0]));
    }

    #[test]
    fn u2f_messages_are_extended_length_apdus() {
        let mut link = link(64, [Some(vec![CMD_MSG, 0x00, 0x02, 0x69, 0x85])]);
        let answer = link.u2f(0x02, 0x07, &[0xEE; 3], &|| true).expect("answer");
        assert_eq!(answer, [0x69, 0x85]);
        assert_eq!(
            link.gatt.written,
            [vec![
                CMD_MSG, 0x00, 12, 0x00, 0x02, 0x07, 0x00, 0x00, 0x00, 0x03, 0xEE, 0xEE, 0xEE,
                0x00, 0x00
            ]]
        );
    }

    #[test]
    fn fido2_is_preferred_over_u2f() {
        assert_eq!(choose_revision(Some(&[0xE0])), Some(REVISION_FIDO2));
        assert_eq!(choose_revision(Some(&[0xC0])), Some(REVISION_U2F_1_2));
        assert_eq!(choose_revision(Some(&[0x80])), Some(REVISION_U2F_1_1));
        assert_eq!(choose_revision(Some(&[0x00])), None);
        assert_eq!(choose_revision(Some(&[])), None);
        assert_eq!(choose_revision(None), None);
    }
}
