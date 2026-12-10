//! Serde mirrors of the emergency-access model. The request carries the invitation token and the
//! grantor's new master password, so it does not derive `Debug`; the reply carries decrypted items
//! and keeps their wiping behaviour.

use std::{fmt, sync::Arc};

use serde::{Deserialize, Serialize};
use vk_vault::model::{
    EmergencyAccessType, EmergencyGrant, EmergencyItem, EmergencyOverview, EmergencyReply,
    EmergencyRequest, EmergencyStatus, EmergencyVault, ItemId,
};
use zeroize::Zeroizing;

use super::ItemDraftDto;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmergencyStatusDto {
    Invited,
    Accepted,
    Confirmed,
    RecoveryInitiated,
    RecoveryApproved,
}

impl From<EmergencyStatus> for EmergencyStatusDto {
    fn from(status: EmergencyStatus) -> Self {
        match status {
            EmergencyStatus::Invited => Self::Invited,
            EmergencyStatus::Accepted => Self::Accepted,
            EmergencyStatus::Confirmed => Self::Confirmed,
            EmergencyStatus::RecoveryInitiated => Self::RecoveryInitiated,
            EmergencyStatus::RecoveryApproved => Self::RecoveryApproved,
        }
    }
}

impl From<EmergencyStatusDto> for EmergencyStatus {
    fn from(status: EmergencyStatusDto) -> Self {
        match status {
            EmergencyStatusDto::Invited => Self::Invited,
            EmergencyStatusDto::Accepted => Self::Accepted,
            EmergencyStatusDto::Confirmed => Self::Confirmed,
            EmergencyStatusDto::RecoveryInitiated => Self::RecoveryInitiated,
            EmergencyStatusDto::RecoveryApproved => Self::RecoveryApproved,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmergencyAccessTypeDto {
    View,
    Takeover,
}

impl From<EmergencyAccessType> for EmergencyAccessTypeDto {
    fn from(access: EmergencyAccessType) -> Self {
        match access {
            EmergencyAccessType::View => Self::View,
            EmergencyAccessType::Takeover => Self::Takeover,
        }
    }
}

impl From<EmergencyAccessTypeDto> for EmergencyAccessType {
    fn from(access: EmergencyAccessTypeDto) -> Self {
        match access {
            EmergencyAccessTypeDto::View => Self::View,
            EmergencyAccessTypeDto::Takeover => Self::Takeover,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyGrantDto {
    pub id: Arc<str>,
    pub user_id: Arc<str>,
    pub email: String,
    pub name: String,
    pub status: EmergencyStatusDto,
    pub access: EmergencyAccessTypeDto,
    pub wait_time_days: u32,
}

impl From<EmergencyGrant> for EmergencyGrantDto {
    fn from(grant: EmergencyGrant) -> Self {
        let EmergencyGrant {
            id,
            user_id,
            email,
            name,
            status,
            access,
            wait_time_days,
        } = grant;
        Self {
            id,
            user_id,
            email,
            name,
            status: status.into(),
            access: access.into(),
            wait_time_days,
        }
    }
}

impl From<EmergencyGrantDto> for EmergencyGrant {
    fn from(grant: EmergencyGrantDto) -> Self {
        let EmergencyGrantDto {
            id,
            user_id,
            email,
            name,
            status,
            access,
            wait_time_days,
        } = grant;
        Self {
            id,
            user_id,
            email,
            name,
            status: status.into(),
            access: access.into(),
            wait_time_days,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyOverviewDto {
    pub trusted: Vec<EmergencyGrantDto>,
    pub granted: Vec<EmergencyGrantDto>,
}

impl From<EmergencyOverview> for EmergencyOverviewDto {
    fn from(overview: EmergencyOverview) -> Self {
        let EmergencyOverview { trusted, granted } = overview;
        Self {
            trusted: trusted.into_iter().map(Into::into).collect(),
            granted: granted.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<EmergencyOverviewDto> for EmergencyOverview {
    fn from(overview: EmergencyOverviewDto) -> Self {
        let EmergencyOverviewDto { trusted, granted } = overview;
        Self {
            trusted: trusted.into_iter().map(Into::into).collect(),
            granted: granted.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct EmergencyItemDto {
    pub id: Arc<str>,
    pub draft: ItemDraftDto,
}

impl From<EmergencyItem> for EmergencyItemDto {
    fn from(item: EmergencyItem) -> Self {
        let EmergencyItem { id, draft } = item;
        Self {
            id: id.0,
            draft: draft.into(),
        }
    }
}

impl From<EmergencyItemDto> for EmergencyItem {
    fn from(item: EmergencyItemDto) -> Self {
        let EmergencyItemDto { id, draft } = item;
        Self {
            id: ItemId(id),
            draft: draft.into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct EmergencyVaultDto {
    pub items: Vec<EmergencyItemDto>,
    pub unreadable: usize,
}

impl From<EmergencyVault> for EmergencyVaultDto {
    fn from(vault: EmergencyVault) -> Self {
        let EmergencyVault { items, unreadable } = vault;
        Self {
            items: items.into_iter().map(Into::into).collect(),
            unreadable,
        }
    }
}

impl From<EmergencyVaultDto> for EmergencyVault {
    fn from(vault: EmergencyVaultDto) -> Self {
        let EmergencyVaultDto { items, unreadable } = vault;
        Self {
            items: items.into_iter().map(Into::into).collect(),
            unreadable,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum EmergencyRequestDto {
    Overview,
    Invite {
        email: String,
        access: EmergencyAccessTypeDto,
        wait_time_days: u32,
    },
    Reinvite {
        id: Arc<str>,
    },
    Accept {
        id: Arc<str>,
        token: String,
    },
    Fingerprint {
        id: Arc<str>,
    },
    Confirm {
        id: Arc<str>,
        fingerprint: String,
    },
    Update {
        id: Arc<str>,
        access: EmergencyAccessTypeDto,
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
    Takeover {
        id: Arc<str>,
        new_password: Zeroizing<String>,
    },
}

impl fmt::Debug for EmergencyRequestDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept { id, .. } => f
                .debug_struct("Accept")
                .field("id", id)
                .field("token", &"<redacted>")
                .finish(),
            Self::Takeover { id, .. } => f
                .debug_struct("Takeover")
                .field("id", id)
                .field("new_password", &"<redacted>")
                .finish(),
            Self::Overview => f.write_str("Overview"),
            Self::Invite {
                email,
                access,
                wait_time_days,
            } => f
                .debug_struct("Invite")
                .field("email", email)
                .field("access", access)
                .field("wait_time_days", wait_time_days)
                .finish(),
            Self::Reinvite { id } => f.debug_struct("Reinvite").field("id", id).finish(),
            Self::Fingerprint { id } => f.debug_struct("Fingerprint").field("id", id).finish(),
            Self::Confirm { id, .. } => f.debug_struct("Confirm").field("id", id).finish(),
            Self::Update {
                id,
                access,
                wait_time_days,
            } => f
                .debug_struct("Update")
                .field("id", id)
                .field("access", access)
                .field("wait_time_days", wait_time_days)
                .finish(),
            Self::Remove { id } => f.debug_struct("Remove").field("id", id).finish(),
            Self::Initiate { id } => f.debug_struct("Initiate").field("id", id).finish(),
            Self::Approve { id } => f.debug_struct("Approve").field("id", id).finish(),
            Self::Reject { id } => f.debug_struct("Reject").field("id", id).finish(),
            Self::View { id } => f.debug_struct("View").field("id", id).finish(),
        }
    }
}

impl From<EmergencyRequest> for EmergencyRequestDto {
    fn from(request: EmergencyRequest) -> Self {
        match request {
            EmergencyRequest::Overview => Self::Overview,
            EmergencyRequest::Invite {
                email,
                access,
                wait_time_days,
            } => Self::Invite {
                email,
                access: access.into(),
                wait_time_days,
            },
            EmergencyRequest::Reinvite { id } => Self::Reinvite { id },
            EmergencyRequest::Accept { id, token } => Self::Accept { id, token },
            EmergencyRequest::Fingerprint { id } => Self::Fingerprint { id },
            EmergencyRequest::Confirm { id, fingerprint } => Self::Confirm { id, fingerprint },
            EmergencyRequest::Update {
                id,
                access,
                wait_time_days,
            } => Self::Update {
                id,
                access: access.into(),
                wait_time_days,
            },
            EmergencyRequest::Remove { id } => Self::Remove { id },
            EmergencyRequest::Initiate { id } => Self::Initiate { id },
            EmergencyRequest::Approve { id } => Self::Approve { id },
            EmergencyRequest::Reject { id } => Self::Reject { id },
            EmergencyRequest::View { id } => Self::View { id },
            EmergencyRequest::Takeover { id, new_password } => Self::Takeover { id, new_password },
        }
    }
}

impl From<EmergencyRequestDto> for EmergencyRequest {
    fn from(request: EmergencyRequestDto) -> Self {
        match request {
            EmergencyRequestDto::Overview => Self::Overview,
            EmergencyRequestDto::Invite {
                email,
                access,
                wait_time_days,
            } => Self::Invite {
                email,
                access: access.into(),
                wait_time_days,
            },
            EmergencyRequestDto::Reinvite { id } => Self::Reinvite { id },
            EmergencyRequestDto::Accept { id, token } => Self::Accept { id, token },
            EmergencyRequestDto::Fingerprint { id } => Self::Fingerprint { id },
            EmergencyRequestDto::Confirm { id, fingerprint } => Self::Confirm { id, fingerprint },
            EmergencyRequestDto::Update {
                id,
                access,
                wait_time_days,
            } => Self::Update {
                id,
                access: access.into(),
                wait_time_days,
            },
            EmergencyRequestDto::Remove { id } => Self::Remove { id },
            EmergencyRequestDto::Initiate { id } => Self::Initiate { id },
            EmergencyRequestDto::Approve { id } => Self::Approve { id },
            EmergencyRequestDto::Reject { id } => Self::Reject { id },
            EmergencyRequestDto::View { id } => Self::View { id },
            EmergencyRequestDto::Takeover { id, new_password } => {
                Self::Takeover { id, new_password }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum EmergencyReplyDto {
    Done,
    Overview(EmergencyOverviewDto),
    Fingerprint(String),
    Vault(EmergencyVaultDto),
}

impl From<EmergencyReply> for EmergencyReplyDto {
    fn from(reply: EmergencyReply) -> Self {
        match reply {
            EmergencyReply::Done => Self::Done,
            EmergencyReply::Overview(overview) => Self::Overview(overview.into()),
            EmergencyReply::Fingerprint(phrase) => Self::Fingerprint(phrase),
            EmergencyReply::Vault(vault) => Self::Vault(vault.into()),
        }
    }
}

impl From<EmergencyReplyDto> for EmergencyReply {
    fn from(reply: EmergencyReplyDto) -> Self {
        match reply {
            EmergencyReplyDto::Done => Self::Done,
            EmergencyReplyDto::Overview(overview) => Self::Overview(overview.into()),
            EmergencyReplyDto::Fingerprint(phrase) => Self::Fingerprint(phrase),
            EmergencyReplyDto::Vault(vault) => Self::Vault(vault.into()),
        }
    }
}
