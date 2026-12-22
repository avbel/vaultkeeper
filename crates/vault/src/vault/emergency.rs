//! Emergency access: the grantor confirms a contact by sending them the user key, and the grantee
//! later views the grantor's items or sets a new master password with that key.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use vk_api::emergency::{EmergencyAccess, access_type, status};
use vk_crypto::{EncString, Kdf, MasterKey, PrivateKey, PublicKey, SymmetricKey};
use vk_gen::fingerprint_phrase;

use super::Inner;
use crate::{
    Error, Result, UnsupportedEncryption, blob,
    emergency::{
        EmergencyAccessType, EmergencyGrant, EmergencyItem, EmergencyOverview, EmergencyReply,
        EmergencyRequest, EmergencyStatus, EmergencyVault,
    },
    keys::{KeyRing, decrypt_private_key, parse},
    model::ItemId,
    reveal,
};

const NO_PRIVATE_KEY: &str =
    "This account has no encryption key pair, so it cannot use emergency access";
const KEY_CHANGED: &str =
    "The contact's key is not the one you compared. Nothing was sent; open the contact again";
const NOT_APPROVED: &str = "Recovery has not been approved yet";
const VIEW_ONLY: &str = "This contact may only view the vault, not take it over";
const TAKEOVER_ONLY: &str = "This contact may only take over the account, not view the vault";
const NO_KEY_FROM_SERVER: &str = "The server did not send the vault key";

impl Inner {
    pub(crate) async fn emergency(
        self: &Arc<Self>,
        request: EmergencyRequest,
    ) -> Result<EmergencyReply> {
        let ctx = self.unlocked_ctx()?;
        match &request {
            EmergencyRequest::Overview => Ok(EmergencyReply::Overview(
                self.emergency_overview(&ctx).await?,
            )),
            EmergencyRequest::Invite {
                email,
                access,
                wait_time_days,
            } => {
                let email = email.trim();
                let access = access.to_wire();
                self.call(&ctx, |client, token| async move {
                    client
                        .invite_emergency_contact(&token, email, access, *wait_time_days)
                        .await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Reinvite { id } => {
                self.call(&ctx, |client, token| async move {
                    client.reinvite_emergency_contact(&token, id).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Accept { id, token: invite } => {
                let invite = invite.trim();
                self.call(&ctx, |client, token| async move {
                    client.accept_emergency_invite(&token, id, invite).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Fingerprint { id } => {
                let (user_id, key) = self.grantee_key(&ctx, id).await?;
                Ok(EmergencyReply::Fingerprint(fingerprint_phrase(
                    &user_id, &key,
                )))
            }
            EmergencyRequest::Confirm { id, fingerprint } => {
                self.emergency_confirm(id, fingerprint).await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Update {
                id,
                access,
                wait_time_days,
            } => {
                let access = access.to_wire();
                self.call(&ctx, |client, token| async move {
                    client
                        .update_emergency_contact(&token, id, access, *wait_time_days)
                        .await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Remove { id } => {
                self.call(&ctx, |client, token| async move {
                    client.delete_emergency_access(&token, id).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Initiate { id } => {
                self.call(&ctx, |client, token| async move {
                    client.initiate_emergency_recovery(&token, id).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Approve { id } => {
                self.call(&ctx, |client, token| async move {
                    client.approve_emergency_recovery(&token, id).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::Reject { id } => {
                self.call(&ctx, |client, token| async move {
                    client.reject_emergency_recovery(&token, id).await
                })
                .await?;
                Ok(EmergencyReply::Done)
            }
            EmergencyRequest::View { id } => {
                Ok(EmergencyReply::Vault(self.emergency_view(&ctx, id).await?))
            }
            EmergencyRequest::Takeover { id, new_password } => {
                self.emergency_takeover(&ctx, id, new_password.clone())
                    .await?;
                Ok(EmergencyReply::Done)
            }
        }
    }

    async fn emergency_overview(self: &Arc<Self>, ctx: &super::Ctx) -> Result<EmergencyOverview> {
        let trusted = self
            .call(ctx, |client, token| async move {
                client.trusted_contacts(&token).await
            })
            .await?;
        let granted = self
            .call(ctx, |client, token| async move {
                client.granted_contacts(&token).await
            })
            .await?;
        Ok(EmergencyOverview {
            trusted: trusted
                .into_iter()
                .filter_map(|grant| grant_view(grant, true))
                .collect(),
            granted: granted
                .into_iter()
                .filter_map(|grant| grant_view(grant, false))
                .collect(),
        })
    }

    /// The grantee's user id and public key (SubjectPublicKeyInfo DER), from the grantor's list.
    async fn grantee_key(
        self: &Arc<Self>,
        ctx: &super::Ctx,
        id: &str,
    ) -> Result<(String, Vec<u8>)> {
        let trusted = self
            .call(ctx, |client, token| async move {
                client.trusted_contacts(&token).await
            })
            .await?;
        let grantee = trusted
            .into_iter()
            .find(|grant| grant.id == id)
            .and_then(|grant| grant.grantee_id)
            .ok_or(Error::NotFound)?;
        let encoded = self
            .call(ctx, |client, token| {
                let grantee = grantee.clone();
                async move { client.user_public_key(&token, &grantee).await }
            })
            .await?;
        let key = STANDARD
            .decode(encoded.trim())
            .map_err(|_| Error::Emergency("The server sent an unreadable public key".to_owned()))?;
        Ok((grantee, key))
    }

    /// Hands the user key to the grantee, so, like a login-request approval, it waits for an
    /// upgrade that is changing that key and is refused while one is unfinished.
    async fn emergency_confirm(self: &Arc<Self>, id: &str, shown: &str) -> Result<()> {
        let _serial = self.sync_lock.lock().await;
        let ctx = &self.writable_ctx()?;
        let (user_id, key) = self.grantee_key(ctx, id).await?;
        if fingerprint_phrase(&user_id, &key) != shown {
            return Err(Error::Emergency(KEY_CHANGED.to_owned()));
        }
        let user_key = ctx.keys.user().to_bytes();
        let wrapped = PublicKey::from_spki_der(&key)?
            .encrypt(&user_key)?
            .to_string();
        let wrapped = wrapped.as_str();
        self.call(ctx, |client, token| async move {
            client.confirm_emergency_contact(&token, id, wrapped).await
        })
        .await
    }

    /// This account's RSA key, which opens what a grantor encrypted to it.
    fn own_private_key(&self) -> Result<PrivateKey> {
        self.read_unlocked(|active, unlocked| {
            let wrapped = active
                .record
                .private_key
                .as_deref()
                .ok_or_else(|| Error::Emergency(NO_PRIVATE_KEY.to_owned()))?;
            decrypt_private_key(wrapped, &unlocked.keys.user())
        })
    }

    fn grantor_key(&self, wrapped: Option<&str>) -> Result<SymmetricKey> {
        let wrapped = wrapped
            .filter(|text| !text.is_empty())
            .ok_or_else(|| Error::Emergency(NO_KEY_FROM_SERVER.to_owned()))?;
        let bytes = parse(wrapped)?.decrypt_with_private_key(&self.own_private_key()?)?;
        Ok(SymmetricKey::from_bytes(&bytes)?)
    }

    /// The server accepts /view only for View grants and /takeover only for Takeover grants, both
    /// once recovery is approved; checking first gives the user a reason instead of "not valid".
    async fn approved_grant(
        self: &Arc<Self>,
        ctx: &super::Ctx,
        id: &str,
        wanted: u8,
    ) -> Result<EmergencyAccess> {
        let granted = self
            .call(ctx, |client, token| async move {
                client.granted_contacts(&token).await
            })
            .await?;
        let grant = granted
            .into_iter()
            .find(|grant| grant.id == id)
            .ok_or(Error::NotFound)?;
        if grant.r#type != wanted {
            let reason = if wanted == access_type::VIEW {
                TAKEOVER_ONLY
            } else {
                VIEW_ONLY
            };
            return Err(Error::Emergency(reason.to_owned()));
        }
        if grant.status != status::RECOVERY_APPROVED {
            return Err(Error::Emergency(NOT_APPROVED.to_owned()));
        }
        Ok(grant)
    }

    async fn emergency_view(
        self: &Arc<Self>,
        ctx: &super::Ctx,
        id: &str,
    ) -> Result<EmergencyVault> {
        self.approved_grant(ctx, id, access_type::VIEW).await?;
        let view = self
            .call(ctx, |client, token| async move {
                client.emergency_view(&token, id).await
            })
            .await?;
        let grantor_key = self.grantor_key(view.key_encrypted.as_deref())?;
        let ring = KeyRing::build(grantor_key, None, &[], None)?;
        let mut items = Vec::new();
        let mut unreadable = 0;
        for cipher in view
            .ciphers
            .iter()
            .filter(|cipher| cipher.deleted_date.is_none())
        {
            // A V2 grantor's personal items are blobs: read them through their projection.
            let opened = blob::project(cipher, &ring)
                .and_then(|projected| reveal::draft(projected.as_ref().unwrap_or(cipher), &ring));
            match opened {
                Ok(draft) => items.push(EmergencyItem {
                    id: ItemId(Arc::from(cipher.id.as_str())),
                    draft,
                }),
                Err(error) => {
                    tracing::warn!(%error, "an emergency vault item did not decrypt");
                    unreadable += 1;
                }
            }
        }
        Ok(EmergencyVault { items, unreadable })
    }

    async fn emergency_takeover(
        self: &Arc<Self>,
        ctx: &super::Ctx,
        id: &str,
        new_password: zeroize::Zeroizing<String>,
    ) -> Result<()> {
        let grant = self.approved_grant(ctx, id, access_type::TAKEOVER).await?;
        let grantor_email = grant.email.ok_or_else(|| {
            Error::Emergency("The server did not send the account's email".to_owned())
        })?;

        let takeover = self
            .call(ctx, |client, token| async move {
                client.emergency_takeover(&token, id).await
            })
            .await?;
        let grantor_key = self.grantor_key(takeover.key_encrypted.as_deref())?;
        if grantor_key.is_cose() {
            // Whether official clients accept a takeover of a V2 account done this way is
            // unconfirmed; the read-only view works.
            return Err(UnsupportedEncryption::EmergencyTakeoverV2.into());
        }
        let kdf = Kdf::from_wire(
            takeover.kdf,
            takeover.kdf_iterations,
            takeover.kdf_memory,
            takeover.kdf_parallelism,
        )?;
        let (hash, wrapped) = self
            .config
            .runtime
            .spawn_blocking(move || -> Result<(String, String)> {
                let master = MasterKey::derive(new_password.as_bytes(), &grantor_email, &kdf)?;
                let wrapped = EncString::encrypt(&grantor_key.to_bytes(), &master.stretch())?;
                Ok((
                    master.server_hash(new_password.as_bytes()),
                    wrapped.to_string(),
                ))
            })
            .await
            .map_err(Error::task)??;
        let (hash, wrapped) = (hash.as_str(), wrapped.as_str());
        self.call(ctx, |client, token| async move {
            client
                .set_emergency_password(&token, id, hash, wrapped)
                .await
        })
        .await
    }
}

fn grant_view(grant: EmergencyAccess, as_grantor: bool) -> Option<EmergencyGrant> {
    let status = EmergencyStatus::from_wire(grant.status);
    let access = EmergencyAccessType::from_wire(grant.r#type);
    let (Some(status), Some(access)) = (status, access) else {
        tracing::warn!(
            status = grant.status,
            access = grant.r#type,
            "unknown emergency access grant"
        );
        return None;
    };
    let user_id = if as_grantor {
        grant.grantee_id
    } else {
        grant.grantor_id
    };
    Some(EmergencyGrant {
        id: Arc::from(grant.id.as_str()),
        user_id: Arc::from(user_id.unwrap_or_default().as_str()),
        email: grant.email.unwrap_or_default(),
        name: grant.name.unwrap_or_default(),
        status,
        access,
        wait_time_days: grant.wait_time_days,
    })
}
