//! Emergency access as the UI sees it: the grants of this account, and the requests it can make.
//!
//! One request/reply pair keeps the surface small (and the IPC protocol with it); the vault answers
//! each request with the matching reply.

use std::sync::Arc;

use zeroize::Zeroizing;

use crate::model::{ItemDraft, ItemId};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyStatus {
    Invited,
    Accepted,
    Confirmed,
    RecoveryInitiated,
    RecoveryApproved,
}

impl EmergencyStatus {
    #[must_use]
    pub const fn from_wire(status: u8) -> Option<Self> {
        match status {
            vk_api::emergency::status::INVITED => Some(Self::Invited),
            vk_api::emergency::status::ACCEPTED => Some(Self::Accepted),
            vk_api::emergency::status::CONFIRMED => Some(Self::Confirmed),
            vk_api::emergency::status::RECOVERY_INITIATED => Some(Self::RecoveryInitiated),
            vk_api::emergency::status::RECOVERY_APPROVED => Some(Self::RecoveryApproved),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyAccessType {
    View,
    Takeover,
}

impl EmergencyAccessType {
    #[must_use]
    pub const fn from_wire(access: u8) -> Option<Self> {
        match access {
            vk_api::emergency::access_type::VIEW => Some(Self::View),
            vk_api::emergency::access_type::TAKEOVER => Some(Self::Takeover),
            _ => None,
        }
    }

    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::View => vk_api::emergency::access_type::VIEW,
            Self::Takeover => vk_api::emergency::access_type::TAKEOVER,
        }
    }
}

/// One grant. In [`EmergencyOverview::trusted`] the other side is the grantee, in
/// [`EmergencyOverview::granted`] the grantor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergencyGrant {
    pub id: Arc<str>,
    /// The other account's user id.
    pub user_id: Arc<str>,
    pub email: String,
    pub name: String,
    pub status: EmergencyStatus,
    pub access: EmergencyAccessType,
    pub wait_time_days: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmergencyOverview {
    /// People this account trusts (it is the grantor).
    pub trusted: Vec<EmergencyGrant>,
    /// Accounts that trust this one (it is the grantee).
    pub granted: Vec<EmergencyGrant>,
}

pub struct EmergencyItem {
    pub id: ItemId,
    pub draft: ItemDraft,
}

/// The grantor's personal items, decrypted for reading. Items that would not decrypt are only
/// counted.
pub struct EmergencyVault {
    pub items: Vec<EmergencyItem>,
    pub unreadable: usize,
}

pub enum EmergencyRequest {
    Overview,
    Invite {
        email: String,
        access: EmergencyAccessType,
        wait_time_days: u32,
    },
    Reinvite {
        id: Arc<str>,
    },
    /// `token` is the one in the invitation email's link.
    Accept {
        id: Arc<str>,
        token: String,
    },
    /// The five-word phrase of the contact's public key, to compare with what they see.
    Fingerprint {
        id: Arc<str>,
    },
    /// Sends the user key to the contact. `fingerprint` is the phrase the user saw and approved;
    /// a key that no longer matches it is refused.
    Confirm {
        id: Arc<str>,
        fingerprint: String,
    },
    Update {
        id: Arc<str>,
        access: EmergencyAccessType,
        wait_time_days: u32,
    },
    Remove {
        id: Arc<str>,
    },
    Initiate {
        id: Arc<str>,
    },
    Approve {
        id: Arc<str>,
    },
    Reject {
        id: Arc<str>,
    },
    View {
        id: Arc<str>,
    },
    /// Sets the grantor's new master password. Irreversible for the grantor.
    Takeover {
        id: Arc<str>,
        new_password: Zeroizing<String>,
    },
}

pub enum EmergencyReply {
    Done,
    Overview(EmergencyOverview),
    Fingerprint(String),
    Vault(EmergencyVault),
}
