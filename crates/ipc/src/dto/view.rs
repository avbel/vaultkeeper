//! Wire mirrors of the non-secret vault view types.
//!
//! List DTOs hold the vault's `Arc<str>` fields, so encoding a search result shares strings
//! instead of copying them.

use std::{collections::HashMap, hash::Hash, sync::Arc};

use serde::{Deserialize, Serialize};
use url::Url;
use vk_vault::{
    DuoPrompt, TwoFactorProvider,
    model::{
        AccountEncryption, AccountView, AttachmentView, AuthRequestView, BatchAction,
        CollectionView, CopyField, Filter, FolderView, ItemCounts, ItemKind, ItemSummary,
        LoginStep, OrganizationView, RecordKind, SessionState,
    },
};

use crate::ConvertError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemKindDto {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    Record(RecordKindDto),
    Unsupported(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordKindDto {
    BankAccount,
    DriversLicense,
    Passport,
}

impl From<RecordKind> for RecordKindDto {
    fn from(kind: RecordKind) -> Self {
        match kind {
            RecordKind::BankAccount => Self::BankAccount,
            RecordKind::DriversLicense => Self::DriversLicense,
            RecordKind::Passport => Self::Passport,
        }
    }
}

impl From<RecordKindDto> for RecordKind {
    fn from(kind: RecordKindDto) -> Self {
        match kind {
            RecordKindDto::BankAccount => Self::BankAccount,
            RecordKindDto::DriversLicense => Self::DriversLicense,
            RecordKindDto::Passport => Self::Passport,
        }
    }
}

impl From<ItemKind> for ItemKindDto {
    fn from(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Login => Self::Login,
            ItemKind::SecureNote => Self::SecureNote,
            ItemKind::Card => Self::Card,
            ItemKind::Identity => Self::Identity,
            ItemKind::SshKey => Self::SshKey,
            ItemKind::Record(kind) => Self::Record(kind.into()),
            ItemKind::Unsupported(raw) => Self::Unsupported(raw),
        }
    }
}

impl From<ItemKindDto> for ItemKind {
    fn from(kind: ItemKindDto) -> Self {
        match kind {
            ItemKindDto::Login => Self::Login,
            ItemKindDto::SecureNote => Self::SecureNote,
            ItemKindDto::Card => Self::Card,
            ItemKindDto::Identity => Self::Identity,
            ItemKindDto::SshKey => Self::SshKey,
            ItemKindDto::Record(kind) => Self::Record(kind.into()),
            ItemKindDto::Unsupported(raw) => Self::Unsupported(raw),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionStateDto {
    LoggedOut,
    Locked { server: String, email: String },
    Unlocked { server: String, email: String },
}

impl From<SessionState> for SessionStateDto {
    fn from(state: SessionState) -> Self {
        match state {
            SessionState::LoggedOut => Self::LoggedOut,
            SessionState::Locked { server, email } => Self::Locked {
                server: server.into(),
                email,
            },
            SessionState::Unlocked { server, email } => Self::Unlocked {
                server: server.into(),
                email,
            },
        }
    }
}

impl TryFrom<SessionStateDto> for SessionState {
    type Error = ConvertError;

    fn try_from(state: SessionStateDto) -> Result<Self, ConvertError> {
        Ok(match state {
            SessionStateDto::LoggedOut => Self::LoggedOut,
            SessionStateDto::Locked { server, email } => Self::Locked {
                server: Url::parse(&server)?,
                email,
            },
            SessionStateDto::Unlocked { server, email } => Self::Unlocked {
                server: Url::parse(&server)?,
                email,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDto {
    pub id: Arc<str>,
    pub server: String,
    pub email: Arc<str>,
    pub active: bool,
    pub logged_in: bool,
    pub pin_unlock: bool,
    pub encryption: Option<AccountEncryptionDto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountEncryptionDto {
    V1,
    V2 { security_version: Option<u64> },
}

impl From<AccountEncryption> for AccountEncryptionDto {
    fn from(encryption: AccountEncryption) -> Self {
        match encryption {
            AccountEncryption::V1 => Self::V1,
            AccountEncryption::V2 { security_version } => Self::V2 { security_version },
        }
    }
}

impl From<AccountEncryptionDto> for AccountEncryption {
    fn from(encryption: AccountEncryptionDto) -> Self {
        match encryption {
            AccountEncryptionDto::V1 => Self::V1,
            AccountEncryptionDto::V2 { security_version } => Self::V2 { security_version },
        }
    }
}

impl From<AccountView> for AccountDto {
    fn from(account: AccountView) -> Self {
        Self {
            id: account.id,
            server: account.server.into(),
            email: account.email,
            active: account.active,
            logged_in: account.logged_in,
            pin_unlock: account.pin_unlock,
            encryption: account.encryption.map(Into::into),
        }
    }
}

impl TryFrom<AccountDto> for AccountView {
    type Error = ConvertError;

    fn try_from(account: AccountDto) -> Result<Self, ConvertError> {
        Ok(Self {
            id: account.id,
            server: Url::parse(&account.server)?,
            email: account.email,
            active: account.active,
            logged_in: account.logged_in,
            pin_unlock: account.pin_unlock,
            encryption: account.encryption.map(Into::into),
        })
    }
}

/// The same fields as [`AuthRequestView`]; nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRequestDto {
    pub id: Arc<str>,
    pub device: String,
    pub ip_address: String,
    pub created: String,
    pub fingerprint: String,
}

impl From<AuthRequestView> for AuthRequestDto {
    fn from(request: AuthRequestView) -> Self {
        let AuthRequestView {
            id,
            device,
            ip_address,
            created,
            fingerprint,
        } = request;
        Self {
            id,
            device,
            ip_address,
            created,
            fingerprint,
        }
    }
}

impl From<AuthRequestDto> for AuthRequestView {
    fn from(request: AuthRequestDto) -> Self {
        let AuthRequestDto {
            id,
            device,
            ip_address,
            created,
            fingerprint,
        } = request;
        Self {
            id,
            device,
            ip_address,
            created,
            fingerprint,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummaryDto {
    pub id: Arc<str>,
    pub kind: ItemKindDto,
    pub name: Arc<str>,
    pub subtitle: Arc<str>,
    pub favorite: bool,
    pub folder_id: Option<Arc<str>>,
    pub organization_id: Option<Arc<str>>,
    pub primary_uri: Option<Arc<str>>,
    pub has_password: bool,
    pub has_totp: bool,
    pub reprompt: bool,
    pub deleted: bool,
    pub archived: bool,
    pub editable: bool,
    pub view_password: bool,
    pub keyless: bool,
}

impl From<&ItemSummary> for ItemSummaryDto {
    fn from(item: &ItemSummary) -> Self {
        Self {
            id: Arc::clone(&item.id.0),
            kind: item.kind.into(),
            name: Arc::clone(&item.name),
            subtitle: Arc::clone(&item.subtitle),
            favorite: item.favorite,
            folder_id: item.folder_id.clone(),
            organization_id: item.organization_id.clone(),
            primary_uri: item.primary_uri.clone(),
            has_password: item.has_password,
            has_totp: item.has_totp,
            reprompt: item.reprompt,
            deleted: item.deleted,
            archived: item.archived,
            editable: item.editable,
            view_password: item.view_password,
            keyless: item.keyless,
        }
    }
}

impl From<ItemSummaryDto> for ItemSummary {
    fn from(item: ItemSummaryDto) -> Self {
        Self {
            id: vk_vault::model::ItemId(item.id),
            kind: item.kind.into(),
            name: item.name,
            subtitle: item.subtitle,
            favorite: item.favorite,
            folder_id: item.folder_id,
            organization_id: item.organization_id,
            primary_uri: item.primary_uri,
            has_password: item.has_password,
            has_totp: item.has_totp,
            reprompt: item.reprompt,
            deleted: item.deleted,
            archived: item.archived,
            editable: item.editable,
            view_password: item.view_password,
            keyless: item.keyless,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyFieldDto {
    Username,
    Password,
    Totp,
    Uri,
    Notes,
    CardNumber,
    CardCode,
    Email,
    Phone,
    SshPublicKey,
    SshPrivateKey,
    Record(RecordKindDto, u64),
    Custom(u64),
}

impl From<CopyField> for CopyFieldDto {
    fn from(field: CopyField) -> Self {
        match field {
            CopyField::Username => Self::Username,
            CopyField::Password => Self::Password,
            CopyField::Totp => Self::Totp,
            CopyField::Uri => Self::Uri,
            CopyField::Notes => Self::Notes,
            CopyField::CardNumber => Self::CardNumber,
            CopyField::CardCode => Self::CardCode,
            CopyField::Email => Self::Email,
            CopyField::Phone => Self::Phone,
            CopyField::SshPublicKey => Self::SshPublicKey,
            CopyField::SshPrivateKey => Self::SshPrivateKey,
            CopyField::Record(kind, index) => {
                Self::Record(kind.into(), u64::try_from(index).unwrap_or(u64::MAX))
            }
            // usize is at most 64 bits on every supported target.
            CopyField::Custom(index) => Self::Custom(u64::try_from(index).unwrap_or(u64::MAX)),
        }
    }
}

impl TryFrom<CopyFieldDto> for CopyField {
    type Error = ConvertError;

    fn try_from(field: CopyFieldDto) -> Result<Self, ConvertError> {
        Ok(match field {
            CopyFieldDto::Username => Self::Username,
            CopyFieldDto::Password => Self::Password,
            CopyFieldDto::Totp => Self::Totp,
            CopyFieldDto::Uri => Self::Uri,
            CopyFieldDto::Notes => Self::Notes,
            CopyFieldDto::CardNumber => Self::CardNumber,
            CopyFieldDto::CardCode => Self::CardCode,
            CopyFieldDto::Email => Self::Email,
            CopyFieldDto::Phone => Self::Phone,
            CopyFieldDto::SshPublicKey => Self::SshPublicKey,
            CopyFieldDto::SshPrivateKey => Self::SshPrivateKey,
            CopyFieldDto::Record(kind, index) => Self::Record(
                kind.into(),
                usize::try_from(index).map_err(|_| ConvertError::FieldIndex(index))?,
            ),
            CopyFieldDto::Custom(index) => {
                Self::Custom(usize::try_from(index).map_err(|_| ConvertError::FieldIndex(index))?)
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BatchActionDto {
    Move(Option<Arc<str>>),
    Trash,
    Restore,
    Archive,
    Unarchive,
    DeletePermanently,
}

impl From<&BatchAction> for BatchActionDto {
    fn from(action: &BatchAction) -> Self {
        match action {
            BatchAction::Move(folder) => Self::Move(folder.clone()),
            BatchAction::Trash => Self::Trash,
            BatchAction::Restore => Self::Restore,
            BatchAction::Archive => Self::Archive,
            BatchAction::Unarchive => Self::Unarchive,
            BatchAction::DeletePermanently => Self::DeletePermanently,
        }
    }
}

impl From<BatchActionDto> for BatchAction {
    fn from(action: BatchActionDto) -> Self {
        match action {
            BatchActionDto::Move(folder) => Self::Move(folder),
            BatchActionDto::Trash => Self::Trash,
            BatchActionDto::Restore => Self::Restore,
            BatchActionDto::Archive => Self::Archive,
            BatchActionDto::Unarchive => Self::Unarchive,
            BatchActionDto::DeletePermanently => Self::DeletePermanently,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterDto {
    pub kind: Option<ItemKindDto>,
    pub folder: Option<Option<Arc<str>>>,
    pub organization: Option<Option<Arc<str>>>,
    pub collection: Option<Arc<str>>,
    pub favorites_only: bool,
    pub archive: bool,
    pub trash: bool,
}

impl From<&Filter> for FilterDto {
    fn from(filter: &Filter) -> Self {
        Self {
            kind: filter.kind.map(Into::into),
            folder: filter.folder.clone(),
            organization: filter.organization.clone(),
            collection: filter.collection.clone(),
            favorites_only: filter.favorites_only,
            archive: filter.archive,
            trash: filter.trash,
        }
    }
}

impl From<FilterDto> for Filter {
    fn from(filter: FilterDto) -> Self {
        Self {
            kind: filter.kind.map(Into::into),
            folder: filter.folder,
            organization: filter.organization,
            collection: filter.collection,
            favorites_only: filter.favorites_only,
            archive: filter.archive,
            trash: filter.trash,
        }
    }
}

/// Maps travel as pairs so the wire format does not depend on a key type being hashable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCountsDto {
    pub all: u64,
    pub favorites: u64,
    pub kinds: Vec<(ItemKindDto, u64)>,
    pub no_folder: u64,
    pub folders: Vec<(Arc<str>, u64)>,
    pub organizations: Vec<(Arc<str>, u64)>,
    pub archive: u64,
    pub trash: u64,
    pub sends: u64,
}

fn wire_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn local_count(count: u64) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

fn wire_counts<K, D: From<K>>(counts: HashMap<K, usize>) -> Vec<(D, u64)> {
    counts
        .into_iter()
        .map(|(key, count)| (D::from(key), wire_count(count)))
        .collect()
}

fn local_counts<D, K: From<D> + Eq + Hash>(counts: Vec<(D, u64)>) -> HashMap<K, usize> {
    counts
        .into_iter()
        .map(|(key, count)| (K::from(key), local_count(count)))
        .collect()
}

impl From<ItemCounts> for ItemCountsDto {
    fn from(counts: ItemCounts) -> Self {
        Self {
            all: wire_count(counts.all),
            favorites: wire_count(counts.favorites),
            kinds: wire_counts(counts.kinds),
            no_folder: wire_count(counts.no_folder),
            folders: wire_counts(counts.folders),
            organizations: wire_counts(counts.organizations),
            archive: wire_count(counts.archive),
            trash: wire_count(counts.trash),
            sends: wire_count(counts.sends),
        }
    }
}

impl From<ItemCountsDto> for ItemCounts {
    fn from(counts: ItemCountsDto) -> Self {
        Self {
            all: local_count(counts.all),
            favorites: local_count(counts.favorites),
            kinds: local_counts(counts.kinds),
            no_folder: local_count(counts.no_folder),
            folders: local_counts(counts.folders),
            organizations: local_counts(counts.organizations),
            archive: local_count(counts.archive),
            trash: local_count(counts.trash),
            sends: local_count(counts.sends),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDto {
    pub id: Arc<str>,
    pub name: Arc<str>,
}

impl From<FolderView> for FolderDto {
    fn from(folder: FolderView) -> Self {
        Self {
            id: folder.id,
            name: folder.name,
        }
    }
}

impl From<FolderDto> for FolderView {
    fn from(folder: FolderDto) -> Self {
        Self {
            id: folder.id,
            name: folder.name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationDto {
    pub id: Arc<str>,
    pub name: Arc<str>,
}

impl From<OrganizationView> for OrganizationDto {
    fn from(organization: OrganizationView) -> Self {
        Self {
            id: organization.id,
            name: organization.name,
        }
    }
}

impl From<OrganizationDto> for OrganizationView {
    fn from(organization: OrganizationDto) -> Self {
        Self {
            id: organization.id,
            name: organization.name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionDto {
    pub id: Arc<str>,
    pub organization_id: Arc<str>,
    pub name: Arc<str>,
    pub read_only: bool,
}

impl From<CollectionView> for CollectionDto {
    fn from(collection: CollectionView) -> Self {
        Self {
            id: collection.id,
            organization_id: collection.organization_id,
            name: collection.name,
            read_only: collection.read_only,
        }
    }
}

impl From<CollectionDto> for CollectionView {
    fn from(collection: CollectionDto) -> Self {
        Self {
            id: collection.id,
            organization_id: collection.organization_id,
            name: collection.name,
            read_only: collection.read_only,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentDto {
    pub id: Arc<str>,
    pub file_name: Arc<str>,
    pub size_bytes: u64,
}

impl From<AttachmentView> for AttachmentDto {
    fn from(attachment: AttachmentView) -> Self {
        Self {
            id: attachment.id,
            file_name: attachment.file_name,
            size_bytes: attachment.size_bytes,
        }
    }
}

impl From<AttachmentDto> for AttachmentView {
    fn from(attachment: AttachmentDto) -> Self {
        Self {
            id: attachment.id,
            file_name: attachment.file_name,
            size_bytes: attachment.size_bytes,
        }
    }
}

/// Two-factor providers travel as their server wire ids, the security-key challenge as the
/// server's JSON text, each Duo prompt as its provider id and `AuthUrl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginStepDto {
    Done,
    TwoFactorRequired {
        providers: Vec<u8>,
        webauthn: Option<String>,
        duo: Vec<(u8, String)>,
    },
    NewDeviceOtpRequired,
    DeviceApprovalPending,
}

impl From<LoginStep> for LoginStepDto {
    fn from(step: LoginStep) -> Self {
        match step {
            LoginStep::Done => Self::Done,
            LoginStep::TwoFactorRequired {
                providers,
                webauthn,
                duo,
            } => Self::TwoFactorRequired {
                providers: providers.into_iter().map(TwoFactorProvider::id).collect(),
                webauthn,
                duo: duo
                    .into_iter()
                    .map(|prompt| (prompt.provider.id(), prompt.auth_url))
                    .collect(),
            },
            LoginStep::NewDeviceOtpRequired => Self::NewDeviceOtpRequired,
            LoginStep::DeviceApprovalPending => Self::DeviceApprovalPending,
        }
    }
}

impl TryFrom<LoginStepDto> for LoginStep {
    type Error = ConvertError;

    fn try_from(step: LoginStepDto) -> Result<Self, ConvertError> {
        Ok(match step {
            LoginStepDto::Done => Self::Done,
            LoginStepDto::TwoFactorRequired {
                providers,
                webauthn,
                duo,
            } => Self::TwoFactorRequired {
                providers: providers
                    .into_iter()
                    .map(provider_from_id)
                    .collect::<Result<_, _>>()?,
                webauthn,
                duo: duo
                    .into_iter()
                    .map(|(id, auth_url)| {
                        Ok(DuoPrompt {
                            provider: provider_from_id(id)?,
                            auth_url,
                        })
                    })
                    .collect::<Result<_, ConvertError>>()?,
            },
            LoginStepDto::NewDeviceOtpRequired => Self::NewDeviceOtpRequired,
            LoginStepDto::DeviceApprovalPending => Self::DeviceApprovalPending,
        })
    }
}

pub(crate) fn provider_from_id(id: u8) -> Result<TwoFactorProvider, ConvertError> {
    TwoFactorProvider::from_id(id).ok_or(ConvertError::UnknownProvider(id))
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::*;
    use crate::frame::{decode, encode};

    /// Model -> DTO -> wire bytes -> DTO, as one direction of an IPC hop does.
    fn over_the_wire<T: Serialize + DeserializeOwned>(dto: &T) -> T {
        let frame = encode(dto).expect("encode");
        decode(&frame[crate::frame::HEADER_LEN..]).expect("decode")
    }

    fn url(text: &str) -> Url {
        Url::parse(text).expect("valid URL")
    }

    #[test]
    fn every_item_kind_round_trips() {
        let kinds = [
            ItemKind::Login,
            ItemKind::SecureNote,
            ItemKind::Card,
            ItemKind::Identity,
            ItemKind::SshKey,
            ItemKind::Record(RecordKind::BankAccount),
            ItemKind::Record(RecordKind::DriversLicense),
            ItemKind::Record(RecordKind::Passport),
            ItemKind::Unsupported(9),
        ];
        for kind in kinds {
            let back = ItemKind::from(over_the_wire(&ItemKindDto::from(kind)));
            assert_eq!(back, kind);
        }
    }

    #[test]
    fn item_counts_round_trip() {
        let counts = ItemCounts {
            all: 7,
            favorites: 2,
            kinds: HashMap::from([(ItemKind::Login, 5), (ItemKind::Unsupported(9), 2)]),
            no_folder: 3,
            folders: HashMap::from([(Arc::from("f1"), 4)]),
            organizations: HashMap::from([(Arc::from("o1"), 1), (Arc::from("o2"), 6)]),
            archive: 3,
            trash: 8,
            sends: 11,
        };
        let back = ItemCounts::from(over_the_wire(&ItemCountsDto::from(counts.clone())));
        assert_eq!(back, counts);
    }

    #[test]
    fn every_session_state_round_trips() {
        let states = [
            SessionState::LoggedOut,
            SessionState::Locked {
                server: url("https://vault.example.com/"),
                email: "alice@example.com".to_owned(),
            },
            SessionState::Unlocked {
                server: url("https://vw.lan:8443/sub/"),
                email: "bob@example.com".to_owned(),
            },
        ];
        for state in states {
            let dto = over_the_wire(&SessionStateDto::from(state.clone()));
            assert_eq!(SessionState::try_from(dto).expect("convert"), state);
        }
    }

    #[test]
    fn session_state_with_a_bad_url_is_rejected() {
        let dto = SessionStateDto::Locked {
            server: "not a url".to_owned(),
            email: "a@b.c".to_owned(),
        };
        assert_eq!(
            SessionState::try_from(dto),
            Err(ConvertError::Url(url::ParseError::RelativeUrlWithoutBase))
        );
    }

    #[test]
    fn account_round_trips_and_rejects_a_bad_url() {
        let account = AccountView {
            id: "user-1".into(),
            server: url("https://vault.example.com/"),
            email: "alice@example.com".into(),
            active: true,
            logged_in: false,
            pin_unlock: true,
            encryption: Some(AccountEncryption::V2 {
                security_version: Some(2),
            }),
        };
        let dto = over_the_wire(&AccountDto::from(account.clone()));
        assert_eq!(
            AccountView::try_from(dto.clone()).expect("convert"),
            account
        );
        for encryption in [None, Some(AccountEncryption::V1)] {
            let other = AccountView {
                encryption,
                ..account.clone()
            };
            let dto = over_the_wire(&AccountDto::from(other.clone()));
            assert_eq!(AccountView::try_from(dto).expect("convert"), other);
        }
        let broken = AccountDto {
            server: "https://".to_owned(),
            ..dto
        };
        assert_eq!(
            AccountView::try_from(broken),
            Err(ConvertError::Url(url::ParseError::EmptyHost))
        );
    }

    #[test]
    fn item_summary_round_trips_with_every_field_set() {
        let item = ItemSummary {
            keyless: false,
            id: vk_vault::model::ItemId("c1".into()),
            kind: ItemKind::Card,
            name: "Visa".into(),
            subtitle: "Visa, *4242".into(),
            favorite: true,
            folder_id: Some("f1".into()),
            organization_id: Some("o1".into()),
            primary_uri: Some("https://bank.example".into()),
            has_password: false,
            has_totp: true,
            reprompt: true,
            deleted: true,
            archived: true,
            editable: false,
            view_password: false,
        };
        let back = ItemSummary::from(over_the_wire(&ItemSummaryDto::from(&item)));
        assert_eq!(back, item);
        let sparse = ItemSummary {
            keyless: false,
            folder_id: None,
            organization_id: None,
            primary_uri: None,
            ..item
        };
        let back = ItemSummary::from(over_the_wire(&ItemSummaryDto::from(&sparse)));
        assert_eq!(back, sparse);
    }

    #[test]
    fn every_copy_field_round_trips() {
        let fields = [
            CopyField::Username,
            CopyField::Password,
            CopyField::Totp,
            CopyField::Uri,
            CopyField::Notes,
            CopyField::CardNumber,
            CopyField::CardCode,
            CopyField::Email,
            CopyField::Phone,
            CopyField::SshPublicKey,
            CopyField::SshPrivateKey,
            CopyField::Record(RecordKind::Passport, 6),
            CopyField::Custom(0),
            CopyField::Custom(41),
        ];
        for field in fields {
            let dto = over_the_wire(&CopyFieldDto::from(field));
            assert_eq!(CopyField::try_from(dto).expect("convert"), field);
        }
    }

    #[test]
    fn filter_keeps_the_difference_between_any_and_none() {
        let filters = [
            Filter::default(),
            Filter {
                kind: Some(ItemKind::SshKey),
                folder: Some(None),
                organization: Some(Some("o1".into())),
                collection: Some("c1".into()),
                favorites_only: true,
                archive: true,
                trash: true,
            },
            Filter {
                folder: Some(Some("f1".into())),
                organization: Some(None),
                ..Filter::default()
            },
        ];
        for filter in filters {
            let back = Filter::from(over_the_wire(&FilterDto::from(&filter)));
            assert_eq!(back, filter);
        }
    }

    #[test]
    fn folder_organization_collection_and_attachment_round_trip() {
        let folder = FolderView {
            id: "f1".into(),
            name: "Work".into(),
        };
        assert_eq!(
            FolderView::from(over_the_wire(&FolderDto::from(folder.clone()))),
            folder
        );
        let organization = OrganizationView {
            id: "o1".into(),
            name: "Family".into(),
        };
        assert_eq!(
            OrganizationView::from(over_the_wire(&OrganizationDto::from(organization.clone()))),
            organization
        );
        let collection = CollectionView {
            id: "c1".into(),
            organization_id: "o1".into(),
            name: "Shared".into(),
            read_only: true,
        };
        assert_eq!(
            CollectionView::from(over_the_wire(&CollectionDto::from(collection.clone()))),
            collection
        );
        let attachment = AttachmentView {
            id: "a1".into(),
            file_name: "scan.pdf".into(),
            size_bytes: 5_000_000_000,
        };
        assert_eq!(
            AttachmentView::from(over_the_wire(&AttachmentDto::from(attachment.clone()))),
            attachment
        );
    }

    #[test]
    fn login_steps_round_trip_with_provider_ids() {
        let steps = [
            LoginStep::Done,
            LoginStep::NewDeviceOtpRequired,
            LoginStep::TwoFactorRequired {
                providers: vec![
                    TwoFactorProvider::Authenticator,
                    TwoFactorProvider::Email,
                    TwoFactorProvider::RecoveryCode,
                ],
                webauthn: None,
                duo: Vec::new(),
            },
            LoginStep::TwoFactorRequired {
                providers: vec![TwoFactorProvider::WebAuthn],
                webauthn: Some(r#"{"challenge":"AQID"}"#.to_owned()),
                duo: Vec::new(),
            },
            LoginStep::TwoFactorRequired {
                providers: vec![TwoFactorProvider::Duo, TwoFactorProvider::YubiKey],
                webauthn: None,
                duo: vec![DuoPrompt {
                    provider: TwoFactorProvider::Duo,
                    auth_url: "https://api-1.duosecurity.com/oauth/v1/authorize?request=x"
                        .to_owned(),
                }],
            },
        ];
        for step in steps {
            let dto = over_the_wire(&LoginStepDto::from(step.clone()));
            assert_eq!(LoginStep::try_from(dto).expect("convert"), step);
        }
        assert_eq!(
            LoginStepDto::from(LoginStep::TwoFactorRequired {
                providers: vec![TwoFactorProvider::Email, TwoFactorProvider::OrganizationDuo],
                webauthn: None,
                duo: vec![DuoPrompt {
                    provider: TwoFactorProvider::OrganizationDuo,
                    auth_url: "https://api-2.duosecurity.com/".to_owned(),
                }],
            }),
            LoginStepDto::TwoFactorRequired {
                providers: vec![1, 6],
                webauthn: None,
                duo: vec![(6, "https://api-2.duosecurity.com/".to_owned())],
            }
        );
    }

    #[test]
    fn unknown_provider_id_is_rejected() {
        // 4 is the retired U2F provider.
        assert_eq!(
            LoginStep::try_from(LoginStepDto::TwoFactorRequired {
                providers: vec![1, 4],
                webauthn: None,
                duo: Vec::new(),
            }),
            Err(ConvertError::UnknownProvider(4))
        );
        assert_eq!(
            LoginStep::try_from(LoginStepDto::TwoFactorRequired {
                providers: vec![2],
                webauthn: None,
                duo: vec![(4, "https://api-1.duosecurity.com/".to_owned())],
            }),
            Err(ConvertError::UnknownProvider(4))
        );
    }
}
