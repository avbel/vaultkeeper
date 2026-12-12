//! Exit statuses of the terminal commands, so a script tells failures apart without parsing
//! stderr. They are part of the CLI's contract: listed in `vaultkeeper --help`, never renumbered.

pub const OTHER: u8 = 1;
pub const USAGE: u8 = 2;
pub const LOCKED: u8 = 3;
pub const LOGGED_OUT: u8 = 4;
pub const NOT_FOUND: u8 = 5;
pub const NO_SUCH_FIELD: u8 = 6;
pub const PRIVATE_FIELD: u8 = 7;
pub const UNREACHABLE: u8 = 8;
pub const DISABLED: u8 = 9;
pub const TIMED_OUT: u8 = 10;
pub const OUTDATED: u8 = 11;
pub const OFFLINE: u8 = 12;

/// A failure with its exit status; `message` is `None` when the command already said everything
/// on stdout (`status`).
#[derive(Debug, thiserror::Error)]
#[error("{}", message.as_deref().unwrap_or_default())]
pub struct CliFailure {
    pub code: u8,
    pub message: Option<String>,
}

#[must_use]
pub fn failure(code: u8, message: impl Into<String>) -> anyhow::Error {
    CliFailure {
        code,
        message: Some(message.into()),
    }
    .into()
}

#[must_use]
pub fn silent(code: u8) -> anyhow::Error {
    CliFailure {
        code,
        message: None,
    }
    .into()
}

/// The status for `error`, looking through any context added on the way up.
#[must_use]
pub fn code_of(error: &anyhow::Error) -> u8 {
    failure_of(error).map_or(OTHER, |failure| failure.code)
}

/// Whether stderr should get the error: everything but a [`silent`] failure.
#[must_use]
pub fn has_message(error: &anyhow::Error) -> bool {
    failure_of(error).is_none_or(|failure| failure.message.is_some())
}

fn failure_of(error: &anyhow::Error) -> Option<&CliFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<CliFailure>())
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn the_code_survives_added_context() {
        let wrapped = Err::<(), _>(failure(PRIVATE_FIELD, "private"))
            .context("DB_PASSWORD: cannot read vk://key/password")
            .expect_err("failed");
        assert_eq!(code_of(&wrapped), PRIVATE_FIELD);
        assert!(has_message(&wrapped));
        assert_eq!(code_of(&anyhow::anyhow!("plain")), OTHER);
        assert!(!has_message(&silent(LOCKED)));
    }
}
