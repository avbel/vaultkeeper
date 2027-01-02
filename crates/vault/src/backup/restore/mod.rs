//! Restoring a backup or importing another app's export: reading the file ([`source`]), deciding what to create ([`plan`]) and
//! encrypting it for the server ([`request`]); see `vault/restore.rs` for the run.

mod csv;
pub(crate) mod document;
mod entry;
mod keepass;
pub(crate) mod plan;
pub(crate) mod request;
pub(crate) mod source;

#[cfg(test)]
mod tests;
