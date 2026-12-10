//! Emergency access calls. Each takes the session's access token; the server decides who may do
//! what, so a refusal comes back as [`crate::Error::Server`].

use serde_json::json;

use super::Client;
use crate::{
    Result,
    emergency::{
        EmergencyAccess, EmergencyAccessList, EmergencyTakeover, EmergencyView, UserPublicKey,
    },
};

impl Client {
    /// `GET /api/emergency-access/trusted`: the contacts this account trusts.
    pub async fn trusted_contacts(&self, access_token: &str) -> Result<Vec<EmergencyAccess>> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", "trusted"])?;
        let list: EmergencyAccessList = self
            .call(self.transport.get(url).bearer_auth(access_token))
            .await?;
        Ok(list.data)
    }

    /// `GET /api/emergency-access/granted`: the accounts that trust this one.
    pub async fn granted_contacts(&self, access_token: &str) -> Result<Vec<EmergencyAccess>> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", "granted"])?;
        let list: EmergencyAccessList = self
            .call(self.transport.get(url).bearer_auth(access_token))
            .await?;
        Ok(list.data)
    }

    /// `POST /api/emergency-access/invite`.
    pub async fn invite_emergency_contact(
        &self,
        access_token: &str,
        email: &str,
        access_type: u8,
        wait_time_days: u32,
    ) -> Result<()> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", "invite"])?;
        let body = json!({"email": email, "type": access_type, "waitTimeDays": wait_time_days});
        self.call_empty(
            self.transport
                .post(url)
                .bearer_auth(access_token)
                .json(&body),
        )
        .await
    }

    /// `POST /api/emergency-access/{id}/reinvite`.
    pub async fn reinvite_emergency_contact(&self, access_token: &str, id: &str) -> Result<()> {
        self.emergency_action(access_token, id, "reinvite").await
    }

    /// `POST /api/emergency-access/{id}/accept`: `token` comes from the invitation email's link.
    pub async fn accept_emergency_invite(
        &self,
        access_token: &str,
        id: &str,
        token: &str,
    ) -> Result<()> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, "accept"])?;
        self.call_empty(
            self.transport
                .post(url)
                .bearer_auth(access_token)
                .json(&json!({"token": token})),
        )
        .await
    }

    /// `POST /api/emergency-access/{id}/confirm`: `key` is the user key encrypted to the grantee's
    /// public key.
    pub async fn confirm_emergency_contact(
        &self,
        access_token: &str,
        id: &str,
        key: &str,
    ) -> Result<()> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, "confirm"])?;
        self.call_empty(
            self.transport
                .post(url)
                .bearer_auth(access_token)
                .json(&json!({"key": key})),
        )
        .await
    }

    /// `PUT /api/emergency-access/{id}`: changes what the contact may do and how long recovery waits.
    pub async fn update_emergency_contact(
        &self,
        access_token: &str,
        id: &str,
        access_type: u8,
        wait_time_days: u32,
    ) -> Result<()> {
        let url = self.transport.endpoint(&["api", "emergency-access", id])?;
        let body = json!({"type": access_type, "waitTimeDays": wait_time_days});
        self.call_empty(
            self.transport
                .put(url)
                .bearer_auth(access_token)
                .json(&body),
        )
        .await
    }

    /// `DELETE /api/emergency-access/{id}`: either side may end a grant.
    pub async fn delete_emergency_access(&self, access_token: &str, id: &str) -> Result<()> {
        let url = self.transport.endpoint(&["api", "emergency-access", id])?;
        self.call_empty(self.transport.delete(url).bearer_auth(access_token))
            .await
    }

    /// `POST /api/emergency-access/{id}/initiate`: the grantee starts the waiting period.
    pub async fn initiate_emergency_recovery(&self, access_token: &str, id: &str) -> Result<()> {
        self.emergency_action(access_token, id, "initiate").await
    }

    /// `POST /api/emergency-access/{id}/approve`: the grantor lets recovery proceed at once.
    pub async fn approve_emergency_recovery(&self, access_token: &str, id: &str) -> Result<()> {
        self.emergency_action(access_token, id, "approve").await
    }

    /// `POST /api/emergency-access/{id}/reject`: the grantor stops a recovery in progress.
    pub async fn reject_emergency_recovery(&self, access_token: &str, id: &str) -> Result<()> {
        self.emergency_action(access_token, id, "reject").await
    }

    /// `POST /api/emergency-access/{id}/view`.
    pub async fn emergency_view(&self, access_token: &str, id: &str) -> Result<EmergencyView> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, "view"])?;
        self.call(self.transport.post(url).bearer_auth(access_token))
            .await
    }

    /// `POST /api/emergency-access/{id}/takeover`.
    pub async fn emergency_takeover(
        &self,
        access_token: &str,
        id: &str,
    ) -> Result<EmergencyTakeover> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, "takeover"])?;
        self.call(self.transport.post(url).bearer_auth(access_token))
            .await
    }

    /// `POST /api/emergency-access/{id}/password`: sets the grantor's new master password. `key` is
    /// the grantor's user key wrapped by the new stretched master key.
    pub async fn set_emergency_password(
        &self,
        access_token: &str,
        id: &str,
        new_master_password_hash: &str,
        key: &str,
    ) -> Result<()> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, "password"])?;
        let body = json!({"newMasterPasswordHash": new_master_password_hash, "key": key});
        self.call_empty(
            self.transport
                .post(url)
                .bearer_auth(access_token)
                .json(&body),
        )
        .await
    }

    /// `GET /api/users/{id}/public-key`: Base64 SubjectPublicKeyInfo DER.
    pub async fn user_public_key(&self, access_token: &str, user_id: &str) -> Result<String> {
        let url = self
            .transport
            .endpoint(&["api", "users", user_id, "public-key"])?;
        let key: UserPublicKey = self
            .call(self.transport.get(url).bearer_auth(access_token))
            .await?;
        Ok(key.public_key)
    }

    async fn emergency_action(&self, access_token: &str, id: &str, action: &str) -> Result<()> {
        let url = self
            .transport
            .endpoint(&["api", "emergency-access", id, action])?;
        self.call_empty(self.transport.post(url).bearer_auth(access_token))
            .await
    }
}
