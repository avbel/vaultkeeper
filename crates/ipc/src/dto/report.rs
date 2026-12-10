//! Wire mirror of the password report.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use vk_vault::model::{ItemId, PasswordReport, PasswordReportItem, SiteBreachHit};

/// Findings only: no password, digest, hash or address crosses the socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReportItemDto {
    pub id: Arc<str>,
    pub weak: Option<u8>,
    pub reused_group: Option<u32>,
    pub exposed: Option<u32>,
    pub site_breach: Option<SiteBreachHitDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteBreachHitDto {
    pub title: Arc<str>,
    pub breach_date: Arc<str>,
    pub password_date: Option<Arc<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordReportDto {
    pub items: Vec<PasswordReportItemDto>,
    pub exposed_checked: bool,
    pub site_breaches_checked: bool,
    pub site_breaches_as_of: Option<Arc<str>>,
}

impl From<SiteBreachHit> for SiteBreachHitDto {
    fn from(hit: SiteBreachHit) -> Self {
        Self {
            title: hit.title,
            breach_date: hit.breach_date,
            password_date: hit.password_date,
        }
    }
}

impl From<SiteBreachHitDto> for SiteBreachHit {
    fn from(hit: SiteBreachHitDto) -> Self {
        Self {
            title: hit.title,
            breach_date: hit.breach_date,
            password_date: hit.password_date,
        }
    }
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
                    site_breach: item.site_breach.map(Into::into),
                })
                .collect(),
            exposed_checked: report.exposed_checked,
            site_breaches_checked: report.site_breaches_checked,
            site_breaches_as_of: report.site_breaches_as_of,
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
                    site_breach: item.site_breach.map(Into::into),
                })
                .collect(),
            exposed_checked: report.exposed_checked,
            site_breaches_checked: report.site_breaches_checked,
            site_breaches_as_of: report.site_breaches_as_of,
        }
    }
}
