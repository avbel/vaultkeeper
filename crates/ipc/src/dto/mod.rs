//! Serde mirrors of the vault model, with conversions both ways. The vault types stay free of
//! serde; these are the only shapes that cross the socket.

mod backup;
mod emergency;
mod error;
mod report;
mod secret;
mod send;
mod view;

pub use backup::{BackupModeDto, BackupOutcomeDto, BackupStatusDto, RestoreOutcomeDto};
pub(crate) use backup::{outcome_from_wire, outcome_to_wire};
pub use emergency::{
    EmergencyAccessTypeDto, EmergencyGrantDto, EmergencyItemDto, EmergencyOverviewDto,
    EmergencyReplyDto, EmergencyRequestDto, EmergencyStatusDto, EmergencyVaultDto,
};
pub use error::{
    ApiErrorDto, CryptoErrorDto, GenErrorDto, IoErrorDto, IoKind, UNKNOWN_DETAIL, WireError,
};
pub use report::{PasswordReportDto, PasswordReportItemDto, SiteBreachHitDto};
pub use secret::{
    CustomFieldDto, IdentityDto, ItemDataDto, ItemDraftDto, ItemUriDto, LoginRequestDto,
    PasswordHistoryEntryDto, SshKeyDto, TotpCodeDto, TwoFactorAnswerDto,
};
pub use send::{SendDraftDto, SendKindDto, SendSummaryDto};
pub use view::{
    AccountDto, AccountEncryptionDto, AttachmentDto, AuthRequestDto, BatchActionDto, CollectionDto,
    CopyFieldDto, FilterDto, FolderDto, ItemCountsDto, ItemKindDto, ItemSummaryDto, LoginStepDto,
    OrganizationDto, SessionStateDto,
};
