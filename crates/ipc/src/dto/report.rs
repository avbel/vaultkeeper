//! Wire mirror of the password report.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use vk_vault::model::{ItemId, PasswordReport, PasswordReportItem};

/// Findings only: no password, digest or hash crosses the socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReportItemDto {
    pub id: Arc<str>,
    pub weak: Option<u8>,
    pub reused_group: Option<u32>,
    pub exposed: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReportDto {
    pub items: Vec<PasswordReportItemDto>,
    pub exposed_checked: bool,
}

impl From<PasswordReport> for PasswordReportDto {
    fn from(report: PasswordReport) -> Self {
        Self {
            items: report
                .items
                .into_iter()
                .map(|item| PasswordReportItemDto {
                    id: item.id.0,
                    weak: item.weak,
                    reused_group: item.reused_group,
                    exposed: item.exposed,
                })
                .collect(),
            exposed_checked: report.exposed_checked,
        }
    }
}

impl From<PasswordReportDto> for PasswordReport {
    fn from(report: PasswordReportDto) -> Self {
        Self {
            items: report
                .items
                .into_iter()
                .map(|item| PasswordReportItem {
                    id: ItemId(item.id),
                    weak: item.weak,
                    reused_group: item.reused_group,
                    exposed: item.exposed,
                })
                .collect(),
            exposed_checked: report.exposed_checked,
        }
    }
}
