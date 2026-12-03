//! `user_oidc_identities` storage for [`UserStore`].

use async_trait::async_trait;
use scryer_application::{AppResult, UserOidcIdentity, UserOidcIdentityRepository};
use scryer_domain::{AppPermissionMask, User};

use super::store::UserStore;

#[async_trait]
impl UserOidcIdentityRepository for UserStore {
    async fn get_by_subject(
        &self,
        issuer: &str,
        subject: &str,
    ) -> AppResult<Option<UserOidcIdentity>> {
        let _ = (issuer, subject);
        todo!("oidc: get_by_subject")
    }

    async fn list_by_user_id(&self, user_id: &str) -> AppResult<Vec<UserOidcIdentity>> {
        let _ = user_id;
        todo!("oidc: list_by_user_id")
    }

    async fn create(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
        let _ = identity;
        todo!("oidc: create")
    }

    async fn create_user_with_identity(
        &self,
        user: User,
        app_permissions: AppPermissionMask,
        identity: UserOidcIdentity,
    ) -> AppResult<(User, UserOidcIdentity)> {
        let _ = (user, app_permissions, identity);
        todo!("oidc: create_user_with_identity")
    }

    async fn record_login(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
        let _ = identity;
        todo!("oidc: record_login")
    }

    async fn delete_for_user(&self, user_id: &str, identity_id: &str) -> AppResult<()> {
        let _ = (user_id, identity_id);
        todo!("oidc: delete_for_user")
    }
}
