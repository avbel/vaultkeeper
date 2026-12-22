//! Login with device, approving side: other devices' requests for this account, fetched when
//! the websocket reports one (or reconnects), and answered with the user key encrypted to the
//! requester's public key.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, TimeDelta, Utc};
use vk_api::models::AuthRequest;
use vk_crypto::PublicKey;
use vk_gen::fingerprint_phrase;

use super::{Inner, lock};
use crate::{Error, Result, model::AuthRequestView};

/// Requests older than this are gone from the server (Vaultwarden purges them at 15 minutes).
const REQUEST_LIFETIME: TimeDelta = TimeDelta::minutes(15);

#[derive(Default)]
pub(crate) struct AuthRequests {
    /// The session they were fetched for; a lock or switch makes them stale.
    epoch: u64,
    list: Vec<PendingRequest>,
    /// The public key each request was first listed with, and when.
    first_keys: HashMap<Arc<str>, (Vec<u8>, DateTime<Utc>)>,
    /// Listed again under the same id with another key: never offered for approval.
    tampered: HashSet<Arc<str>>,
}

impl AuthRequests {
    /// The user compares the fingerprint of the key shown first, so a server that later swaps
    /// the key under the same id must not receive the user key for it. A request's age counts
    /// from when this app first saw it, not from the server's `creationDate`, so a server cannot
    /// keep one alive past the lifetime to re-key it.
    fn pin_keys(
        &mut self,
        fetched: Vec<PendingRequest>,
        now: DateTime<Utc>,
    ) -> Vec<PendingRequest> {
        let listed = |id: &Arc<str>| fetched.iter().any(|request| request.view.id == *id);
        self.first_keys
            .retain(|id, (_, seen)| listed(id) || now - *seen < REQUEST_LIFETIME);
        self.tampered.retain(|id| listed(id));
        for request in &fetched {
            match self.first_keys.get(&request.view.id) {
                Some((key, _)) if *key != request.public_key => {
                    tracing::warn!(id = %request.view.id, "a login request changed its public key");
                    self.tampered.insert(Arc::clone(&request.view.id));
                }
                Some(_) => {}
                None => {
                    self.first_keys.insert(
                        Arc::clone(&request.view.id),
                        (request.public_key.clone(), now),
                    );
                }
            }
        }
        let offered = |request: &PendingRequest| {
            !self.tampered.contains(&request.view.id)
                && self
                    .first_keys
                    .get(&request.view.id)
                    .is_some_and(|(_, seen)| now - *seen < REQUEST_LIFETIME)
        };
        fetched
            .into_iter()
            .filter(|request| offered(request))
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct PendingRequest {
    view: AuthRequestView,
    public_key: Vec<u8>,
}

impl Inner {
    pub(crate) fn auth_request_views(&self) -> Vec<AuthRequestView> {
        let Some(epoch) = self.current_epoch() else {
            return Vec::new();
        };
        let requests = lock(&self.auth_requests);
        if requests.epoch != epoch {
            return Vec::new();
        }
        requests
            .list
            .iter()
            .map(|request| request.view.clone())
            .collect()
    }

    pub(crate) fn spawn_auth_request_refresh(self: &Arc<Self>) {
        let inner = Arc::clone(self);
        self.config.runtime.spawn(async move {
            if let Err(error) = inner.refresh_auth_requests().await {
                tracing::debug!(%error, "could not fetch login requests");
            }
        });
    }

    pub(crate) async fn refresh_auth_requests(self: &Arc<Self>) -> Result<()> {
        let Ok(ctx) = self.unlocked_ctx() else {
            return Ok(());
        };
        let email = self.read_unlocked(|active, _| Ok(active.record.email.to_lowercase()))?;
        let token = self.access_token(&ctx, None).await?;
        let fetched = ctx.client.pending_auth_requests(&token).await?;
        let now = Utc::now();
        let list: Vec<PendingRequest> = fetched
            .into_iter()
            .filter(|request| request.is_pending() && is_fresh(request, now))
            .filter_map(|request| pending_request(request, &email))
            .collect();
        {
            if !self.is_current(ctx.epoch) {
                return Ok(());
            }
            let mut requests = lock(&self.auth_requests);
            let list = requests.pin_keys(list, now);
            if requests.epoch == ctx.epoch && requests.list == list {
                return Ok(());
            }
            requests.epoch = ctx.epoch;
            requests.list = list;
        }
        self.bump();
        Ok(())
    }

    /// Approving sends the user key; denying makes the server delete the request.
    pub(crate) async fn answer_auth_request(
        self: &Arc<Self>,
        id: &str,
        approve: bool,
    ) -> Result<()> {
        // An approval hands out the user key, so it waits for an upgrade that is changing it.
        let _serial = self.sync_lock.lock().await;
        let ctx = if approve {
            self.writable_ctx()?
        } else {
            self.unlocked_ctx()?
        };
        let public_key = {
            let requests = lock(&self.auth_requests);
            requests
                .list
                .iter()
                .find(|request| requests.epoch == ctx.epoch && *request.view.id == *id)
                .map(|request| request.public_key.clone())
                .ok_or(Error::NotFound)?
        };
        let key = if approve {
            let user_key = ctx.keys.user().to_bytes();
            Some(
                PublicKey::from_spki_der(&public_key)?
                    .encrypt(&user_key)?
                    .to_string(),
            )
        } else {
            None
        };
        let token = self.access_token(&ctx, None).await?;
        let answered = ctx
            .client
            .answer_auth_request(&token, id, key.as_deref())
            .await;
        // Answered, or refused for good (already answered elsewhere, expired): done here. A
        // network or server failure keeps it, so the user can try again.
        let settled = match &answered {
            Ok(()) => true,
            Err(vk_api::Error::Server { status, .. }) => {
                (400..500).contains(status) && !matches!(status, 401 | 408 | 429)
            }
            Err(_) => false,
        };
        if settled {
            lock(&self.auth_requests)
                .list
                .retain(|request| *request.view.id != *id);
            self.bump();
        }
        answered.map_err(Error::from)
    }
}

fn is_fresh(request: &AuthRequest, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(&request.creation_date).map_or(true, |created| {
        now - created.with_timezone(&Utc) < REQUEST_LIFETIME
    })
}

fn pending_request(request: AuthRequest, email: &str) -> Option<PendingRequest> {
    let public_key = STANDARD.decode(&request.public_key).ok()?;
    Some(PendingRequest {
        view: AuthRequestView {
            id: Arc::from(request.id.as_str()),
            device: request.request_device_type,
            ip_address: request.request_ip_address,
            created: request.creation_date,
            fingerprint: fingerprint_phrase(email, &public_key),
        },
        public_key,
    })
}
