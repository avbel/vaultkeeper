//! Demo emergency-access state: who this account trusts, whose accounts it can recover, and the
//! status transitions the real server walks through.

use std::sync::Arc;

use vk_vault::{
    Error, Result,
    model::{
        EmergencyAccessType, EmergencyGrant, EmergencyItem, EmergencyOverview, EmergencyReply,
        EmergencyRequest, EmergencyStatus, EmergencyVault, ItemData, ItemDraft, ItemId,
    },
};
use zeroize::Zeroizing;

use super::data::empty_draft;

pub const MOCK_EMERGENCY_FINGERPRINT: &str = "alpha-bravo-charlie-delta-echo";

pub struct MockEmergency {
    trusted: Vec<EmergencyGrant>,
    granted: Vec<EmergencyGrant>,
    next_id: u32,
}

fn grant(
    id: &str,
    user_id: &str,
    email: &str,
    name: &str,
    status: EmergencyStatus,
    access: EmergencyAccessType,
    wait_time_days: u32,
) -> EmergencyGrant {
    EmergencyGrant {
        id: Arc::from(id),
        user_id: Arc::from(user_id),
        email: email.to_owned(),
        name: name.to_owned(),
        status,
        access,
        wait_time_days,
    }
}

fn refusal(message: &str) -> Error {
    Error::Emergency(message.to_owned())
}

fn demo_items() -> Vec<EmergencyItem> {
    let login = ItemData::Login {
        username: "erin@example.com".to_owned(),
        password: Zeroizing::new("correct-horse-battery".to_owned()),
        totp: Zeroizing::new(String::new()),
        uris: vec!["https://bank.example.com".to_owned()],
    };
    let drafts: [ItemDraft; 3] = [
        empty_draft("Bank", login),
        empty_draft("Router admin", ItemData::SecureNote),
        empty_draft("Safe combination", ItemData::SecureNote),
    ];
    drafts
        .into_iter()
        .enumerate()
        .map(|(index, draft)| EmergencyItem {
            id: ItemId(Arc::from(format!("emergency-item-{index}"))),
            draft,
        })
        .collect()
}

impl Default for MockEmergency {
    fn default() -> Self {
        Self {
            trusted: vec![
                grant(
                    "grant-carol",
                    "user-carol",
                    "carol@home.example.net",
                    "Carol",
                    EmergencyStatus::Invited,
                    EmergencyAccessType::View,
                    7,
                ),
                grant(
                    "grant-dave",
                    "user-dave",
                    "dave@example.org",
                    "Dave",
                    EmergencyStatus::Confirmed,
                    EmergencyAccessType::Takeover,
                    14,
                ),
            ],
            granted: vec![
                grant(
                    "grant-erin",
                    "user-erin",
                    "erin@example.net",
                    "Erin",
                    EmergencyStatus::RecoveryApproved,
                    EmergencyAccessType::View,
                    7,
                ),
                grant(
                    "grant-gina",
                    "user-gina",
                    "gina@example.net",
                    "Gina",
                    EmergencyStatus::RecoveryApproved,
                    EmergencyAccessType::Takeover,
                    7,
                ),
                grant(
                    "grant-frank",
                    "user-frank",
                    "frank@example.net",
                    "Frank",
                    EmergencyStatus::Confirmed,
                    EmergencyAccessType::View,
                    30,
                ),
            ],
            next_id: 0,
        }
    }
}

impl MockEmergency {
    fn find(&mut self, id: &str) -> Result<&mut EmergencyGrant> {
        self.trusted
            .iter_mut()
            .chain(self.granted.iter_mut())
            .find(|grant| grant.id.as_ref() == id)
            .ok_or(Error::NotFound)
    }

    fn set_status(&mut self, id: &str, status: EmergencyStatus) -> Result<EmergencyReply> {
        self.find(id)?.status = status;
        Ok(EmergencyReply::Done)
    }

    /// An unknown id is a grant the (mock) server knew all along: it appears as accepted.
    fn accept(&mut self, id: &Arc<str>) -> Result<EmergencyReply> {
        if self.find(id).is_ok() {
            return self.set_status(id, EmergencyStatus::Accepted);
        }
        self.granted.push(grant(
            id,
            "user-new",
            "new@example.com",
            "",
            EmergencyStatus::Accepted,
            EmergencyAccessType::View,
            7,
        ));
        Ok(EmergencyReply::Done)
    }

    fn view(&mut self, id: &str) -> Result<EmergencyReply> {
        let grant = self.find(id)?;
        if grant.status != EmergencyStatus::RecoveryApproved {
            return Err(refusal("Recovery has not been approved yet"));
        }
        if grant.access != EmergencyAccessType::View {
            return Err(refusal(
                "This contact may only take over the account, not view the vault",
            ));
        }
        Ok(EmergencyReply::Vault(EmergencyVault {
            items: demo_items(),
            unreadable: 0,
        }))
    }

    /// The name and id of the request's grant, for [`super::MockCall`]; never the secrets in it.
    pub fn describe(request: &EmergencyRequest) -> (&'static str, Option<String>) {
        match request {
            EmergencyRequest::Overview => ("overview", None),
            EmergencyRequest::Invite { email, .. } => ("invite", Some(email.clone())),
            EmergencyRequest::Reinvite { id } => ("reinvite", Some(id.to_string())),
            EmergencyRequest::Accept { id, .. } => ("accept", Some(id.to_string())),
            EmergencyRequest::Fingerprint { id } => ("fingerprint", Some(id.to_string())),
            EmergencyRequest::Confirm { id, .. } => ("confirm", Some(id.to_string())),
            EmergencyRequest::Update { id, .. } => ("update", Some(id.to_string())),
            EmergencyRequest::Remove { id } => ("remove", Some(id.to_string())),
            EmergencyRequest::Initiate { id } => ("initiate", Some(id.to_string())),
            EmergencyRequest::Approve { id } => ("approve", Some(id.to_string())),
            EmergencyRequest::Reject { id } => ("reject", Some(id.to_string())),
            EmergencyRequest::View { id } => ("view", Some(id.to_string())),
            EmergencyRequest::Takeover { id, .. } => ("takeover", Some(id.to_string())),
        }
    }

    pub fn apply(&mut self, request: EmergencyRequest) -> Result<EmergencyReply> {
        match request {
            EmergencyRequest::Overview => Ok(EmergencyReply::Overview(EmergencyOverview {
                trusted: self.trusted.clone(),
                granted: self.granted.clone(),
            })),
            EmergencyRequest::Invite {
                email,
                access,
                wait_time_days,
            } => {
                self.next_id += 1;
                let id = format!("grant-new-{}", self.next_id);
                let name = email.split('@').next().unwrap_or_default().to_owned();
                self.trusted.push(grant(
                    &id,
                    &format!("user-new-{}", self.next_id),
                    &email,
                    &name,
                    EmergencyStatus::Invited,
                    access,
                    wait_time_days,
                ));
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Reinvite { id } => {
                self.find(&id)?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Accept { id, .. } => self.accept(&id),
            EmergencyRequest::Fingerprint { id } => {
                self.find(&id)?;
                Ok(EmergencyReply::Fingerprint(
                    MOCK_EMERGENCY_FINGERPRINT.to_owned(),
                ))
            }
            EmergencyRequest::Confirm { id, fingerprint } => {
                if fingerprint != MOCK_EMERGENCY_FINGERPRINT {
                    return Err(refusal("The contact's key changed since you looked at it"));
                }
                self.set_status(&id, EmergencyStatus::Confirmed)
            }
            EmergencyRequest::Update {
                id,
                access,
                wait_time_days,
            } => {
                let grant = self.find(&id)?;
                grant.access = access;
                grant.wait_time_days = wait_time_days;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Remove { id } => {
                let before = self.trusted.len() + self.granted.len();
                self.trusted
                    .retain(|grant| grant.id.as_ref() != id.as_ref());
                self.granted
                    .retain(|grant| grant.id.as_ref() != id.as_ref());
                if self.trusted.len() + self.granted.len() == before {
                    return Err(Error::NotFound);
                }
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Initiate { id } => {
                self.set_status(&id, EmergencyStatus::RecoveryInitiated)
            }
            EmergencyRequest::Approve { id } => {
                self.set_status(&id, EmergencyStatus::RecoveryApproved)
            }
            EmergencyRequest::Reject { id } => self.set_status(&id, EmergencyStatus::Confirmed),
            EmergencyRequest::View { id } => self.view(&id),
            EmergencyRequest::Takeover { id, .. } => {
                let grant = self.find(&id)?;
                if grant.status != EmergencyStatus::RecoveryApproved
                    || grant.access != EmergencyAccessType::Takeover
                {
                    return Err(refusal("Takeover is not available for this contact"));
                }
                grant.status = EmergencyStatus::Confirmed;
                Ok(EmergencyReply::Done)
            }
        }
    }
}
