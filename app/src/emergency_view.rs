//! Pure mappings for the Emergency access pane: list rows, badges, which actions a grant offers,
//! the invitation link and the form checks.

use std::{collections::BTreeSet, sync::Arc};

use vk_vault::model::{
    EmergencyAccessType, EmergencyGrant, EmergencyOverview, EmergencyStatus, ItemData, ItemDraft,
};

pub const WAIT_CHOICES: [u32; 6] = [1, 2, 7, 14, 30, 90];
pub const DEFAULT_WAIT_DAYS: u32 = 7;

#[must_use]
pub fn days_label(days: u32) -> String {
    vk_i18n::tn("emergency-days", "count", i64::from(days))
}

/// The standard choices plus the grant's own value when the server holds another one, so editing
/// a grant never silently changes its wait time.
#[must_use]
pub fn wait_options(current: Option<u32>) -> Vec<u32> {
    let all: BTreeSet<u32> = WAIT_CHOICES.into_iter().chain(current).collect();
    all.into_iter().collect()
}

#[must_use]
pub fn wait_index(options: &[u32], days: u32) -> Option<usize> {
    options.iter().position(|option| *option == days)
}

#[must_use]
pub fn status_label(status: EmergencyStatus) -> String {
    vk_i18n::t(match status {
        EmergencyStatus::Invited => "emergency-status-invited",
        EmergencyStatus::Accepted => "emergency-status-accepted",
        EmergencyStatus::Confirmed => "emergency-status-confirmed",
        EmergencyStatus::RecoveryInitiated => "emergency-status-recovery-initiated",
        EmergencyStatus::RecoveryApproved => "emergency-status-recovery-approved",
    })
}

/// 0 neutral, 1 accent, 2 success, 3 warning, 4 danger: the colour of the status badge.
#[must_use]
pub const fn badge_tone(status: EmergencyStatus) -> i32 {
    match status {
        EmergencyStatus::Invited => 0,
        EmergencyStatus::Accepted => 1,
        EmergencyStatus::Confirmed => 2,
        EmergencyStatus::RecoveryInitiated => 3,
        EmergencyStatus::RecoveryApproved => 4,
    }
}

#[must_use]
pub fn access_label(access: EmergencyAccessType) -> String {
    vk_i18n::t(match access {
        EmergencyAccessType::View => "emergency-access-view",
        EmergencyAccessType::Takeover => "emergency-access-takeover",
    })
}

#[must_use]
pub const fn access_index(access: EmergencyAccessType) -> i32 {
    match access {
        EmergencyAccessType::View => 0,
        EmergencyAccessType::Takeover => 1,
    }
}

#[must_use]
pub const fn access_from_index(index: i32) -> EmergencyAccessType {
    if index == 1 {
        EmergencyAccessType::Takeover
    } else {
        EmergencyAccessType::View
    }
}

/// Which side of the grant this account is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// This account is the grantor: the contact may recover it.
    Trusted,
    /// This account is the grantee: it may recover the contact's.
    Granted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Actions {
    pub resend: bool,
    pub confirm: bool,
    pub update: bool,
    pub approve: bool,
    pub reject: bool,
    pub initiate: bool,
    pub view: bool,
    pub takeover: bool,
    pub remove: bool,
}

#[must_use]
pub fn remove_label(role: Role) -> String {
    vk_i18n::t(match role {
        Role::Trusted => "emergency-remove-label-remove",
        Role::Granted => "emergency-remove-label-leave",
    })
}

/// The server accepts `view` only on a View grant and `takeover` only on a Takeover one, both
/// once recovery is approved.
#[must_use]
pub const fn actions(role: Role, status: EmergencyStatus, access: EmergencyAccessType) -> Actions {
    use EmergencyStatus::{Accepted, Confirmed, Invited, RecoveryApproved, RecoveryInitiated};
    let none = Actions {
        resend: false,
        confirm: false,
        update: false,
        approve: false,
        reject: false,
        initiate: false,
        view: false,
        takeover: false,
        remove: false,
    };
    match (role, status) {
        (Role::Trusted, Invited) => Actions {
            resend: true,
            remove: true,
            ..none
        },
        (Role::Trusted, Accepted) => Actions {
            confirm: true,
            remove: true,
            ..none
        },
        (Role::Trusted, Confirmed) => Actions {
            update: true,
            remove: true,
            ..none
        },
        (Role::Trusted, RecoveryInitiated) => Actions {
            approve: true,
            reject: true,
            ..none
        },
        (Role::Trusted, RecoveryApproved) => Actions {
            reject: true,
            remove: true,
            ..none
        },
        (Role::Granted, Confirmed) => Actions {
            initiate: true,
            remove: true,
            ..none
        },
        (Role::Granted, RecoveryApproved) => Actions {
            view: matches!(access, EmergencyAccessType::View),
            takeover: matches!(access, EmergencyAccessType::Takeover),
            remove: true,
            ..none
        },
        (Role::Granted, Invited | Accepted | RecoveryInitiated) => Actions {
            remove: true,
            ..none
        },
    }
}

#[must_use]
pub fn display_name(grant: &EmergencyGrant) -> &str {
    if grant.name.trim().is_empty() {
        &grant.email
    } else {
        &grant.name
    }
}

/// The prominent line of a grant that needs the user's decision.
#[must_use]
pub fn notice(role: Role, grant: &EmergencyGrant) -> Option<String> {
    (role == Role::Trusted && grant.status == EmergencyStatus::RecoveryInitiated)
        .then(|| vk_i18n::t1("emergency-notice-asked", "name", display_name(grant)))
}

/// What the user is waiting for, when there is nothing to press.
#[must_use]
pub fn info(role: Role, grant: &EmergencyGrant) -> Option<String> {
    let name = display_name(grant);
    match (role, grant.status) {
        (Role::Trusted, EmergencyStatus::Invited) => {
            Some(vk_i18n::t1("emergency-info-waiting-accept", "name", name))
        }
        (Role::Granted, EmergencyStatus::Accepted | EmergencyStatus::Invited) => {
            Some(vk_i18n::t1("emergency-info-waiting-confirm", "name", name))
        }
        (Role::Granted, EmergencyStatus::RecoveryInitiated) => Some(vk_i18n::t1(
            "emergency-info-waiting-recovery",
            "wait",
            days_label(grant.wait_time_days),
        )),
        (Role::Granted, EmergencyStatus::RecoveryApproved) => {
            Some(vk_i18n::t1("emergency-info-approved", "name", name))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowKind {
    Header,
    Grant,
    Note,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    pub kind: RowKind,
    pub name: String,
    pub subtitle: String,
    pub status: Option<EmergencyStatus>,
    pub grant: Option<Arc<str>>,
    /// The header of the group that holds the grants other people sent invitations for.
    pub accepts: bool,
}

fn header(name: &str, accepts: bool) -> ListRow {
    ListRow {
        kind: RowKind::Header,
        name: name.to_owned(),
        subtitle: String::new(),
        status: None,
        grant: None,
        accepts,
    }
}

fn note(text: &str, accepts: bool) -> ListRow {
    ListRow {
        kind: RowKind::Note,
        name: text.to_owned(),
        subtitle: String::new(),
        status: None,
        grant: None,
        accepts,
    }
}

fn grant_row(grant: &EmergencyGrant) -> ListRow {
    let name = display_name(grant);
    ListRow {
        kind: RowKind::Grant,
        name: name.to_owned(),
        subtitle: if name == grant.email {
            String::new()
        } else {
            grant.email.clone()
        },
        status: Some(grant.status),
        grant: Some(Arc::clone(&grant.id)),
        accepts: false,
    }
}

fn matches_query(grant: &EmergencyGrant, query: &str) -> bool {
    query.is_empty()
        || grant.name.to_lowercase().contains(query)
        || grant.email.to_lowercase().contains(query)
}

fn group(
    rows: &mut Vec<ListRow>,
    grants: &[EmergencyGrant],
    query: &str,
    empty: &str,
    accepts: bool,
) {
    let listed: Vec<ListRow> = grants
        .iter()
        .filter(|grant| matches_query(grant, query))
        .map(grant_row)
        .collect();
    if listed.is_empty() {
        let text = if query.is_empty() {
            empty.to_owned()
        } else {
            vk_i18n::t("browser-picker-no-matches")
        };
        rows.push(note(&text, accepts));
    } else {
        rows.extend(listed);
    }
}

/// Both groups with their headers, filtered by the search field.
#[must_use]
pub fn list_rows(overview: &EmergencyOverview, query: &str) -> Vec<ListRow> {
    let query = query.trim().to_lowercase();
    let mut rows = vec![header(&vk_i18n::t("emergency-group-trusted"), false)];
    group(
        &mut rows,
        &overview.trusted,
        &query,
        &vk_i18n::t("emergency-empty-trusted"),
        false,
    );
    rows.push(header(&vk_i18n::t("emergency-group-granted"), true));
    group(
        &mut rows,
        &overview.granted,
        &query,
        &vk_i18n::t("emergency-empty-granted"),
        true,
    );
    rows
}

#[must_use]
pub fn find_grant<'a>(
    overview: &'a EmergencyOverview,
    id: &str,
) -> Option<(Role, &'a EmergencyGrant)> {
    let in_group =
        |grants: &'a [EmergencyGrant]| grants.iter().find(|grant| grant.id.as_ref() == id);
    in_group(&overview.trusted)
        .map(|grant| (Role::Trusted, grant))
        .or_else(|| in_group(&overview.granted).map(|grant| (Role::Granted, grant)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub id: String,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationError {
    Empty,
    NotAnInvitation,
}

impl InvitationError {
    #[must_use]
    pub fn message(self) -> vk_i18n::Message {
        vk_i18n::msg(match self {
            Self::Empty => "emergency-empty-invitation",
            Self::NotAnInvitation => "emergency-not-invitation",
        })
    }
}

/// Reads the grant id and token from the invitation email's link, whose query sits behind a
/// fragment (`https://host/#/accept-emergency?id=..&token=..`) or directly on the URL.
///
/// # Errors
/// [`InvitationError`] when the text is empty or lacks the id or the token.
pub fn parse_invitation(input: &str) -> Result<Invitation, InvitationError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(InvitationError::Empty);
    }
    let (_, query) = input
        .split_once('?')
        .ok_or(InvitationError::NotAnInvitation)?;
    let query = query.split('#').next().unwrap_or_default();
    let mut id = None;
    let mut token = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "id" if !value.is_empty() => id = Some(value.into_owned()),
            "token" if !value.is_empty() => token = Some(value.into_owned()),
            _ => {}
        }
    }
    match (id, token) {
        (Some(id), Some(token)) if is_grant_id(&id) => Ok(Invitation { id, token }),
        _ => Err(InvitationError::NotAnInvitation),
    }
}

/// The id becomes a request path segment, so a pasted link cannot steer the signed-in request
/// elsewhere on the server with `/` or `.`.
fn is_grant_id(id: &str) -> bool {
    id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// # Errors
/// The text to show when the address cannot be an email; the server checks the rest.
pub fn validate_invite_email(input: &str) -> Result<String, vk_i18n::Message> {
    let email = input.trim();
    if email.is_empty() {
        return Err(vk_i18n::msg("emergency-err-invite-empty"));
    }
    if !email.contains('@') {
        return Err(vk_i18n::msg("emergency-err-invite-invalid"));
    }
    Ok(email.to_owned())
}

/// The floor the official clients set for a master password.
const MIN_PASSWORD_CHARS: usize = 12;

/// # Errors
/// The text to show when the new master password is empty, too short or typed differently twice.
pub fn validate_new_password(password: &str, repeat: &str) -> Result<(), vk_i18n::Message> {
    if password.is_empty() {
        return Err(vk_i18n::msg("emergency-err-password-empty"));
    }
    if password != repeat {
        return Err(vk_i18n::msg("emergency-err-password-mismatch"));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(vk_i18n::msg("emergency-err-password-short"));
    }
    Ok(())
}

/// The second line of a viewer row, taken from what the item holds.
#[must_use]
pub fn item_subtitle(draft: &ItemDraft) -> String {
    match &draft.data {
        ItemData::Login { username, .. } => username.clone(),
        ItemData::Card {
            cardholder_name, ..
        } => cardholder_name.clone(),
        ItemData::Identity(identity) => identity.email.clone(),
        ItemData::SshKey { fingerprint, .. } => fingerprint.clone(),
        ItemData::SecureNote | ItemData::Record(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    fn grant(id: &str, name: &str, email: &str, status: EmergencyStatus) -> EmergencyGrant {
        EmergencyGrant {
            id: Arc::from(id),
            user_id: Arc::from("user"),
            email: email.to_owned(),
            name: name.to_owned(),
            status,
            access: EmergencyAccessType::View,
            wait_time_days: 7,
        }
    }

    fn token_of(link: &str) -> Result<String, InvitationError> {
        parse_invitation(link).map(|invitation| invitation.token)
    }

    #[test]
    fn reads_id_and_token_from_a_link_with_a_fragment() {
        let link = format!(
            "https://vault.example.com/#/accept-emergency?id={ID}&name=Ann&email=a%40b.c&token=abc.def_ghi"
        );
        assert_eq!(
            parse_invitation(&link),
            Ok(Invitation {
                id: ID.to_owned(),
                token: "abc.def_ghi".to_owned()
            })
        );
    }

    #[test]
    fn reads_a_link_without_a_fragment() {
        let link = format!("  https://vault.example.com/accept-emergency?id={ID}&token=tok  ");
        assert_eq!(token_of(&link), Ok("tok".to_owned()));
    }

    #[test]
    fn decodes_url_encoded_values() {
        let link = format!("https://h/#/accept-emergency?id={ID}&token=a%2Bb%3D%3D");
        assert_eq!(token_of(&link), Ok("a+b==".to_owned()));
    }

    #[test]
    fn a_query_before_a_fragment_stops_at_the_fragment() {
        let link = format!("https://h/accept?id={ID}&token=tok#/x");
        assert_eq!(token_of(&link), Ok("tok".to_owned()));
    }

    #[test]
    fn refuses_input_without_id_or_token() {
        let missing = Err(InvitationError::NotAnInvitation);
        assert_eq!(token_of("https://h/#/accept-emergency?token=tok"), missing);
        assert_eq!(
            token_of(&format!("https://h/#/accept-emergency?id={ID}")),
            missing
        );
        assert_eq!(token_of(&format!("https://h/#/x?id={ID}&token=")), missing);
        assert_eq!(token_of("eyJhbGciOi.bare.token"), missing);
        assert_eq!(token_of("https://h/#/x?id=../../x&token=tok"), missing);
        assert_eq!(token_of("https://h/#/x?id=a%2Fb&token=tok"), missing);
        assert_eq!(token_of("   "), Err(InvitationError::Empty));
        assert_eq!(
            InvitationError::NotAnInvitation.message().to_string(),
            "That is not an emergency access invitation link"
        );
    }

    #[test]
    fn status_labels_and_tones() {
        use EmergencyStatus::{Accepted, Confirmed, Invited, RecoveryApproved, RecoveryInitiated};
        let labels = [
            Invited,
            Accepted,
            Confirmed,
            RecoveryInitiated,
            RecoveryApproved,
        ]
        .map(status_label);
        assert_eq!(
            labels,
            [
                "Invited",
                "Accepted",
                "Confirmed",
                "Recovery requested",
                "Recovery approved"
            ]
        );
        assert_eq!(badge_tone(Invited), 0);
        assert_eq!(badge_tone(RecoveryInitiated), 3);
    }

    #[test]
    fn wait_choices_keep_a_foreign_server_value() {
        assert_eq!(wait_options(None), [1, 2, 7, 14, 30, 90]);
        assert_eq!(wait_options(Some(5)), [1, 2, 5, 7, 14, 30, 90]);
        assert_eq!(wait_options(Some(7)), [1, 2, 7, 14, 30, 90]);
        let options = wait_options(None);
        assert_eq!(wait_index(&options, DEFAULT_WAIT_DAYS), Some(2));
        assert_eq!(wait_index(&options, 5), None);
        assert_eq!(days_label(1), "1 day");
        assert_eq!(days_label(14), "14 days");
    }

    #[test]
    fn access_index_round_trips() {
        for access in [EmergencyAccessType::View, EmergencyAccessType::Takeover] {
            assert_eq!(access_from_index(access_index(access)), access);
        }
    }

    #[test]
    fn password_form_needs_a_matching_non_empty_pair() {
        assert!(validate_new_password("", "").is_err());
        assert!(validate_new_password("a", "b").is_err());
        assert!(validate_new_password("twelve chars", "twelve chars").is_ok());
        assert_eq!(
            validate_new_password("short", "short")
                .err()
                .map(|text| text.to_string())
                .as_deref(),
            Some("The master password must have at least 12 characters")
        );
        assert!(validate_new_password("elf élan élève", "elf élan élève").is_ok());
    }

    #[test]
    fn invite_email_needs_an_at_sign() {
        assert!(validate_invite_email("  ").is_err());
        assert!(validate_invite_email("nobody").is_err());
        assert_eq!(validate_invite_email(" a@b.c "), Ok("a@b.c".to_owned()));
    }

    #[test]
    fn actions_follow_role_status_and_access() {
        use EmergencyAccessType::{Takeover, View};
        use EmergencyStatus::{Accepted, Confirmed, Invited, RecoveryApproved, RecoveryInitiated};
        let trusted = |status| actions(Role::Trusted, status, View);
        assert!(trusted(Invited).resend && trusted(Invited).remove);
        assert!(trusted(Accepted).confirm);
        assert!(trusted(Confirmed).update);
        assert!(trusted(RecoveryInitiated).approve && trusted(RecoveryInitiated).reject);
        assert!(!trusted(RecoveryInitiated).remove);
        assert!(trusted(RecoveryApproved).reject && trusted(RecoveryApproved).remove);

        let granted = |status, access| actions(Role::Granted, status, access);
        assert!(granted(Confirmed, View).initiate);
        let view = granted(RecoveryApproved, View);
        assert!(view.view && !view.takeover);
        let takeover = granted(RecoveryApproved, Takeover);
        assert!(takeover.takeover && !takeover.view);
        assert_eq!(
            granted(RecoveryInitiated, View),
            Actions {
                remove: true,
                ..Actions::default()
            }
        );
        assert_eq!(remove_label(Role::Granted), "Leave");
    }

    #[test]
    fn rows_group_filter_and_fall_back_to_notes() {
        let overview = EmergencyOverview {
            trusted: vec![
                grant("a", "Carol", "carol@x.y", EmergencyStatus::Invited),
                grant("b", "", "dave@x.y", EmergencyStatus::Confirmed),
            ],
            granted: Vec::new(),
        };
        let rows = list_rows(&overview, "");
        let kinds: Vec<RowKind> = rows.iter().map(|row| row.kind).collect();
        assert_eq!(
            kinds,
            [
                RowKind::Header,
                RowKind::Grant,
                RowKind::Grant,
                RowKind::Header,
                RowKind::Note
            ]
        );
        assert_eq!(rows[1].subtitle, "carol@x.y");
        assert_eq!(
            (rows[2].name.as_str(), rows[2].subtitle.as_str()),
            ("dave@x.y", "")
        );
        assert!(rows[3].accepts && rows[4].accepts && !rows[0].accepts);

        let filtered = list_rows(&overview, " CAROL ");
        let grants = filtered
            .iter()
            .filter(|row| row.kind == RowKind::Grant)
            .count();
        assert_eq!(grants, 1);
        assert_eq!(list_rows(&overview, "zzz")[1].name, "No matches");
    }

    #[test]
    fn notice_and_info_name_the_contact() {
        let asked = grant("a", "Carol", "c@x.y", EmergencyStatus::RecoveryInitiated);
        assert_eq!(
            notice(Role::Trusted, &asked).as_deref(),
            Some("Carol asked for access")
        );
        assert_eq!(notice(Role::Granted, &asked), None);
        assert_eq!(
            info(Role::Granted, &asked).as_deref(),
            Some("Waiting: access opens after 7 days unless approved sooner")
        );
        let accepted = grant("b", "", "e@x.y", EmergencyStatus::Accepted);
        assert_eq!(
            info(Role::Granted, &accepted).as_deref(),
            Some("Waiting for e@x.y to confirm")
        );
    }
}
