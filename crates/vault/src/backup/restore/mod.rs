//! Restoring a backup: reading the file ([`source`]), deciding what to create ([`plan`]) and
//! encrypting it for the server ([`request`]); see `vault/restore.rs` for the run.

pub(crate) mod document;
pub(crate) mod plan;
pub(crate) mod request;
pub(crate) mod source;

#[cfg(test)]
mod tests;
