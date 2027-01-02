//! The TOTP secret of a KeePass entry, which each app stores its own way.

use keepass::db::{EntryRef, fields};
use zeroize::Zeroizing;

use super::Text;

/// KeePass 2.47+.
const KEEPASS_SECRET: &str = "TimeOtp-Secret-Base32";
const KEEPASS_LENGTH: &str = "TimeOtp-Length";
const KEEPASS_PERIOD: &str = "TimeOtp-Period";
const KEEPASS_ALGORITHM: &str = "TimeOtp-Algorithm";
/// The KeeTrayTOTP plugin; its settings are `period;digits`, with `S` for Steam codes.
const TRAY_SECRET: &str = "TOTP Seed";
const TRAY_SETTINGS: &str = "TOTP Settings";

const DEFAULT_DIGITS: &str = "6";
const DEFAULT_PERIOD: &str = "30";
const DEFAULT_ALGORITHM: &str = "SHA1";

/// The secret as a Bitwarden client takes it (base32, `otpauth://` or `steam://`), and the entry's
/// strings it came from.
pub(super) fn read(entry: &EntryRef<'_>) -> Option<(Text, &'static [&'static str])> {
    let value = |name: &str| {
        entry
            .get(name)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    if let Some(otp) = value(fields::OTP) {
        return Some((from_otp(otp), &[fields::OTP]));
    }
    if let Some(secret) = value(KEEPASS_SECRET) {
        let algorithm = value(KEEPASS_ALGORITHM).map_or(DEFAULT_ALGORITHM, |name| match name {
            "HMAC-SHA-256" => "SHA256",
            "HMAC-SHA-512" => "SHA512",
            _ => DEFAULT_ALGORITHM,
        });
        let uri = otpauth(
            secret,
            value(KEEPASS_LENGTH).unwrap_or(DEFAULT_DIGITS),
            value(KEEPASS_PERIOD).unwrap_or(DEFAULT_PERIOD),
            algorithm,
        );
        let names: &[&str] = &[
            KEEPASS_SECRET,
            KEEPASS_LENGTH,
            KEEPASS_PERIOD,
            KEEPASS_ALGORITHM,
        ];
        return Some((uri, names));
    }
    let secret = value(TRAY_SECRET)?;
    let settings = value(TRAY_SETTINGS).unwrap_or_default();
    let mut settings = settings.split(';').map(str::trim);
    let period = settings.next().filter(|period| !period.is_empty());
    let digits = settings.next().filter(|digits| !digits.is_empty());
    let uri = if digits == Some("S") {
        Zeroizing::new(format!("steam://{}", compact(secret).as_str()))
    } else {
        otpauth(
            secret,
            digits.unwrap_or(DEFAULT_DIGITS),
            period.unwrap_or(DEFAULT_PERIOD),
            DEFAULT_ALGORITHM,
        )
    };
    Some((uri, &[TRAY_SECRET, TRAY_SETTINGS]))
}

/// KeePassXC writes an `otpauth://` address; older plugins wrote `key=…&step=…&size=…`.
fn from_otp(otp: &str) -> Text {
    if !otp.starts_with("key=") {
        return Zeroizing::new(otp.to_owned());
    }
    let part = |name: &str| {
        otp.split('&')
            .filter_map(|part| part.split_once('='))
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value)
    };
    otpauth(
        part("key").unwrap_or_default(),
        part("size").unwrap_or(DEFAULT_DIGITS),
        part("step").unwrap_or(DEFAULT_PERIOD),
        DEFAULT_ALGORITHM,
    )
}

/// The secret alone when everything else is the default.
fn otpauth(secret: &str, digits: &str, period: &str, algorithm: &str) -> Text {
    let secret = compact(secret);
    if (digits, period, algorithm) == (DEFAULT_DIGITS, DEFAULT_PERIOD, DEFAULT_ALGORITHM) {
        return secret;
    }
    Zeroizing::new(format!(
        "otpauth://totp/KeePass?secret={}&digits={digits}&period={period}&algorithm={algorithm}",
        secret.as_str()
    ))
}

/// Without the spaces people group it with, and the padding an address can't hold.
fn compact(secret: &str) -> Text {
    Zeroizing::new(
        secret
            .replace("%3d", "")
            .replace("%3D", "")
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .collect(),
    )
}
