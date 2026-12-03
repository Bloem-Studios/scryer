//! `user_oidc_identities` storage for [`UserStore`].
//!
//! The table holds one row per user per issuer (migration 0377). Its two unique
//! indexes, (issuer, subject) and (user_id, issuer), decide link conflicts; the
//! store reads which one refused an insert only after the insert did nothing.

use async_trait::async_trait;
use scryer_application::error_reasons::oidc as reason;
use scryer_application::{AppError, AppResult, UserOidcIdentity, UserOidcIdentityRepository};
use scryer_domain::{AppPermissionMask, User};

use super::store::{UserStore, insert_user_tx, upsert_app_permission_mask_tx};
use crate::queries::sql_runtime::{SqlArg, SqlExec, SqlRow, SqlRuntime, SqlTx};

const IDENTITY_COLUMNS: &str = "id, user_id, issuer, subject, username, email, display_name,
        provisioned_user, created_at, updated_at, last_login_at";

#[async_trait]
impl UserOidcIdentityRepository for UserStore {
    async fn get_by_subject(
        &self,
        issuer: &str,
        subject: &str,
    ) -> AppResult<Option<UserOidcIdentity>> {
        let sql = format!(
            "SELECT {IDENTITY_COLUMNS} FROM user_oidc_identities WHERE issuer = {{}} AND subject = {{}}"
        );
        let row = SqlRuntime::fetch_optional(
            self.datastore.read_exec(),
            &sql,
            &[
                SqlArg::Text(issuer.to_string()),
                SqlArg::Text(subject.to_string()),
            ],
        )
        .await?;
        row.as_ref().map(row_to_identity).transpose()
    }

    async fn list_by_user_id(&self, user_id: &str) -> AppResult<Vec<UserOidcIdentity>> {
        // Served by the (user_id, issuer) unique index, in its order. A user
        // holds at most one row per issuer, so the list is small and bounded
        // by the issuers ever configured.
        let sql = format!(
            "SELECT {IDENTITY_COLUMNS} FROM user_oidc_identities WHERE user_id = {{}} ORDER BY issuer"
        );
        let rows = SqlRuntime::fetch_all(
            self.datastore.read_exec(),
            &sql,
            &[SqlArg::Text(user_id.to_string())],
        )
        .await?;
        rows.iter().map(row_to_identity).collect()
    }

    async fn create(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
        SqlRuntime::run_in_transaction(&self.datastore, "create_user_oidc_identity", move |tx| {
            let identity = identity.clone();
            Box::pin(async move {
                if insert_identity_if_absent_tx(tx, &identity).await? {
                    return Ok(identity);
                }
                Err(link_conflict_tx(tx, &identity).await?)
            })
        })
        .await
    }

    async fn create_user_with_identity(
        &self,
        user: User,
        app_permissions: AppPermissionMask,
        identity: UserOidcIdentity,
    ) -> AppResult<(User, UserOidcIdentity)> {
        SqlRuntime::run_in_transaction(
            &self.datastore,
            "create_user_with_oidc_identity",
            move |tx| {
                let user = user.clone();
                let identity = identity.clone();
                Box::pin(async move {
                    insert_user_tx(tx, &user).await?;
                    upsert_app_permission_mask_tx(tx, &user.id, app_permissions).await?;
                    if !insert_identity_if_absent_tx(tx, &identity).await? {
                        // Returning the refusal rolls the new user back.
                        return Err(link_conflict_tx(tx, &identity).await?);
                    }
                    Ok((user, identity))
                })
            },
        )
        .await
    }

    async fn record_login(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
        SqlRuntime::run_in_transaction(&self.datastore, "record_user_oidc_login", move |tx| {
            let identity = identity.clone();
            Box::pin(async move {
                let rows = tx
                    .execute(
                        "UPDATE user_oidc_identities
                            SET username = {},
                                email = {},
                                display_name = {},
                                last_login_at = {},
                                updated_at = {}
                          WHERE id = {}",
                        &[
                            SqlArg::OptText(identity.username.clone()),
                            SqlArg::OptText(identity.email.clone()),
                            SqlArg::OptText(identity.display_name.clone()),
                            SqlArg::OptTimestamp(identity.last_login_at),
                            SqlArg::Timestamp(identity.updated_at),
                            SqlArg::Text(identity.id.clone()),
                        ],
                    )
                    .await?;
                if rows == 0 {
                    return Err(identity_not_found(&identity.id));
                }
                Ok(identity)
            })
        })
        .await
    }

    async fn delete_for_user(&self, user_id: &str, identity_id: &str) -> AppResult<()> {
        let user_id = user_id.to_string();
        let identity_id = identity_id.to_string();
        SqlRuntime::run_in_transaction(&self.datastore, "delete_user_oidc_identity", move |tx| {
            let user_id = user_id.clone();
            let identity_id = identity_id.clone();
            Box::pin(async move {
                if SqlRuntime::fetch_optional(
                    SqlExec::Tx(tx),
                    "SELECT id FROM user_oidc_identities WHERE id = {} AND user_id = {}",
                    &[
                        SqlArg::Text(identity_id.clone()),
                        SqlArg::Text(user_id.clone()),
                    ],
                )
                .await?
                .is_none()
                {
                    return Err(identity_not_found(&identity_id));
                }
                // Take the user's row lock first, as the external-account
                // unlink does, so two unlinks cannot each see the other's row
                // as the remaining sign-in method.
                tx.execute(
                    "UPDATE users SET auth_session_version = auth_session_version WHERE id = {}",
                    &[SqlArg::Text(user_id.clone())],
                )
                .await?;
                let rows = tx
                    .execute(
                        "DELETE FROM user_oidc_identities
                          WHERE id = {}
                            AND user_id = {}
                            AND (
                                 EXISTS (SELECT 1 FROM users
                                          WHERE id = {} AND password_hash IS NOT NULL)
                                 OR EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = {})
                                 OR EXISTS (SELECT 1 FROM user_external_accounts
                                             WHERE user_id = {} AND status = 'active')
                                 OR EXISTS (SELECT 1 FROM user_oidc_identities
                                             WHERE user_id = {} AND id <> {})
                            )",
                        &[
                            SqlArg::Text(identity_id.clone()),
                            SqlArg::Text(user_id.clone()),
                            SqlArg::Text(user_id.clone()),
                            SqlArg::Text(user_id.clone()),
                            SqlArg::Text(user_id.clone()),
                            SqlArg::Text(user_id.clone()),
                            SqlArg::Text(identity_id.clone()),
                        ],
                    )
                    .await?;
                if rows == 0 {
                    return Err(AppError::validation_refused(
                        reason::LAST_SIGN_IN_METHOD,
                        "cannot unlink the last way this user can sign in",
                    ));
                }
                Ok(())
            })
        })
        .await
    }
}

/// Inserts the identity unless one of the unique indexes already holds its
/// (issuer, subject) or (user_id, issuer). True when the row was written.
async fn insert_identity_if_absent_tx(
    tx: &mut SqlTx<'_>,
    identity: &UserOidcIdentity,
) -> AppResult<bool> {
    let rows = tx
        .execute(
            "INSERT INTO user_oidc_identities (
                 id, user_id, issuer, subject, username, email, display_name,
                 provisioned_user, created_at, updated_at, last_login_at
             )
             VALUES ({}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
             ON CONFLICT DO NOTHING",
            &[
                SqlArg::Text(identity.id.clone()),
                SqlArg::Text(identity.user_id.clone()),
                SqlArg::Text(identity.issuer.clone()),
                SqlArg::Text(identity.subject.clone()),
                SqlArg::OptText(identity.username.clone()),
                SqlArg::OptText(identity.email.clone()),
                SqlArg::OptText(identity.display_name.clone()),
                SqlArg::Bool(identity.provisioned_user),
                SqlArg::Timestamp(identity.created_at),
                SqlArg::Timestamp(identity.updated_at),
                SqlArg::OptTimestamp(identity.last_login_at),
            ],
        )
        .await?;
    Ok(rows == 1)
}

/// The refusal for an insert the unique indexes turned away.
async fn link_conflict_tx(tx: &mut SqlTx<'_>, identity: &UserOidcIdentity) -> AppResult<AppError> {
    if let Some(row) = SqlRuntime::fetch_optional(
        SqlExec::Tx(tx),
        "SELECT user_id FROM user_oidc_identities WHERE issuer = {} AND subject = {}",
        &[
            SqlArg::Text(identity.issuer.clone()),
            SqlArg::Text(identity.subject.clone()),
        ],
    )
    .await?
    {
        return Ok(if row.text("user_id")? == identity.user_id {
            already_linked()
        } else {
            AppError::validation_refused(
                reason::IDENTITY_LINKED_ELSEWHERE,
                "this provider account is already linked to another Scryer user",
            )
        });
    }
    if SqlRuntime::fetch_optional(
        SqlExec::Tx(tx),
        "SELECT id FROM user_oidc_identities WHERE user_id = {} AND issuer = {}",
        &[
            SqlArg::Text(identity.user_id.clone()),
            SqlArg::Text(identity.issuer.clone()),
        ],
    )
    .await?
    .is_some()
    {
        return Ok(already_linked());
    }
    // The primary key: ids are fresh, so this is not a caller's mistake.
    Err(AppError::Repository(format!(
        "OIDC identity {} was not written and no link conflicts with it",
        identity.id
    )))
}

fn already_linked() -> AppError {
    AppError::validation_refused(
        reason::ALREADY_LINKED,
        "this Scryer user already has an account from this provider linked",
    )
}

fn identity_not_found(identity_id: &str) -> AppError {
    AppError::not_found_reason(
        reason::IDENTITY_NOT_FOUND,
        format!("OIDC identity {identity_id}"),
    )
}

fn row_to_identity(row: &SqlRow) -> AppResult<UserOidcIdentity> {
    Ok(UserOidcIdentity {
        id: row.text("id")?,
        user_id: row.text("user_id")?,
        issuer: row.text("issuer")?,
        subject: row.text("subject")?,
        username: row.opt_text("username")?,
        email: row.opt_text("email")?,
        display_name: row.opt_text("display_name")?,
        provisioned_user: row.bool("provisioned_user")?,
        created_at: row.timestamp("created_at")?,
        updated_at: row.timestamp("updated_at")?,
        last_login_at: row.opt_timestamp("last_login_at")?,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use scryer_application::UserRepository;
    use scryer_domain::UserAccountKind;
    use sqlx::sqlite::SqlitePoolOptions;
    use tokio::sync::Mutex;

    use super::*;
    use crate::queries::sql_runtime::StoreDatastore;

    async fn test_store() -> UserStore {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("create sqlite pool");
        // Only the columns the identity store and its sign-in-method guard read.
        sqlx::raw_sql(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE users (
                id TEXT PRIMARY KEY NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT,
                password_change_required INTEGER NOT NULL DEFAULT 0,
                account_kind TEXT NOT NULL DEFAULT 'local',
                status TEXT NOT NULL DEFAULT 'active',
                auth_session_version TEXT,
                created_at TEXT NOT NULL DEFAULT ''
             );
             CREATE TABLE user_app_permission_masks (
                user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                permission_mask INTEGER NOT NULL,
                updated_at TEXT NOT NULL
             );
             CREATE TABLE webauthn_credentials (
                id TEXT PRIMARY KEY NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE
             );
             CREATE TABLE user_external_accounts (
                id TEXT PRIMARY KEY NOT NULL,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                status TEXT NOT NULL
             );",
        )
        .execute(&pool)
        .await
        .expect("create user tables");
        sqlx::raw_sql(include_str!(
            "../../../scryer/src/db/migrations/0377_user_oidc_identities.sql"
        ))
        .execute(&pool)
        .await
        .expect("apply 0377");
        UserStore::new(StoreDatastore::Sqlite {
            pool,
            writer_gate: Arc::new(Mutex::new(())),
        })
    }

    fn user(id: &str, password: bool) -> User {
        User {
            id: id.to_string(),
            username: format!("{id}-name"),
            password_hash: password.then(|| "hash".to_string()),
            password_change_required: false,
            account_kind: if password {
                UserAccountKind::Local
            } else {
                UserAccountKind::ExternalAutoProvisioned
            },
            authorization: Default::default(),
        }
    }

    fn identity(id: &str, user_id: &str, issuer: &str, subject: &str) -> UserOidcIdentity {
        let now = Utc::now();
        UserOidcIdentity {
            id: id.to_string(),
            user_id: user_id.to_string(),
            issuer: issuer.to_string(),
            subject: subject.to_string(),
            username: Some(format!("{subject}-name")),
            email: None,
            display_name: None,
            provisioned_user: false,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        }
    }

    fn reason_of<T: std::fmt::Debug>(result: AppResult<T>) -> &'static str {
        match result.expect_err("expected a refusal") {
            AppError::ValidationRefused { reason, .. }
            | AppError::NotFoundReason { reason, .. } => reason,
            other => panic!("no reason on {other:?}"),
        }
    }

    async fn count(store: &UserStore, sql: &str) -> i64 {
        SqlRuntime::fetch_optional(store.datastore.read_exec(), sql, &[])
            .await
            .expect("count")
            .expect("one row")
            .i64("n")
            .expect("n")
    }

    async fn exec(store: &UserStore, sql: &'static str) {
        SqlRuntime::run_in_transaction(&store.datastore, "test_exec", move |tx| {
            Box::pin(async move {
                tx.execute(sql, &[]).await?;
                Ok(())
            })
        })
        .await
        .expect(sql);
    }

    #[tokio::test]
    async fn unique_indexes_refuse_links_with_their_reasons() {
        let store = test_store().await;
        for id in ["alice", "bob"] {
            UserRepository::create(&store, user(id, true))
                .await
                .unwrap();
        }
        let linked = UserOidcIdentityRepository::create(
            &store,
            identity("i1", "alice", "https://idp/", "sub-a"),
        )
        .await
        .unwrap();
        assert_eq!(
            store.get_by_subject("https://idp/", "sub-a").await.unwrap(),
            Some(linked.clone())
        );

        assert_eq!(
            reason_of(
                UserOidcIdentityRepository::create(
                    &store,
                    identity("i2", "bob", "https://idp/", "sub-a")
                )
                .await
            ),
            reason::IDENTITY_LINKED_ELSEWHERE
        );
        assert_eq!(
            reason_of(
                UserOidcIdentityRepository::create(
                    &store,
                    identity("i3", "alice", "https://idp/", "sub-a")
                )
                .await
            ),
            reason::ALREADY_LINKED
        );
        assert_eq!(
            reason_of(
                UserOidcIdentityRepository::create(
                    &store,
                    identity("i4", "alice", "https://idp/", "sub-other")
                )
                .await
            ),
            reason::ALREADY_LINKED
        );
        // Another issuer is another account.
        UserOidcIdentityRepository::create(
            &store,
            identity("i5", "alice", "https://other-idp/", "sub-a"),
        )
        .await
        .unwrap();
        let listed = store.list_by_user_id("alice").await.unwrap();
        assert_eq!(
            listed.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            ["i1", "i5"]
        );
        assert!(store.list_by_user_id("bob").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn provisioning_writes_user_mask_and_identity_together_or_not_at_all() {
        let store = test_store().await;
        UserRepository::create(&store, user("owner", true))
            .await
            .unwrap();
        UserOidcIdentityRepository::create(
            &store,
            identity("taken", "owner", "https://idp/", "sub-taken"),
        )
        .await
        .unwrap();

        let mut fresh = identity("new", "new-user", "https://idp/", "sub-new");
        fresh.provisioned_user = true;
        let (created, saved) = store
            .create_user_with_identity(
                user("new-user", false),
                AppPermissionMask::from_permissions([scryer_domain::AppPermission::ManageUsers]),
                fresh.clone(),
            )
            .await
            .unwrap();
        assert_eq!(created.id, "new-user");
        assert_eq!(saved, fresh);
        let stored = store
            .get_by_subject("https://idp/", "sub-new")
            .await
            .unwrap()
            .unwrap();
        assert!(stored.provisioned_user);
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) AS n FROM user_app_permission_masks WHERE user_id = 'new-user'"
            )
            .await,
            1
        );

        assert_eq!(
            reason_of(
                store
                    .create_user_with_identity(
                        user("racer", false),
                        AppPermissionMask::NONE,
                        identity("racer-id", "racer", "https://idp/", "sub-taken"),
                    )
                    .await
            ),
            reason::IDENTITY_LINKED_ELSEWHERE
        );
        assert_eq!(
            count(&store, "SELECT COUNT(*) AS n FROM users WHERE id = 'racer'").await,
            0,
            "the refused user is rolled back"
        );
    }

    #[tokio::test]
    async fn record_login_updates_profile_fields() {
        let store = test_store().await;
        UserRepository::create(&store, user("alice", true))
            .await
            .unwrap();
        let linked = UserOidcIdentityRepository::create(
            &store,
            identity("i1", "alice", "https://idp/", "sub-a"),
        )
        .await
        .unwrap();
        let now = Utc::now();
        store
            .record_login(UserOidcIdentity {
                username: Some("renamed".into()),
                email: Some("a@example".into()),
                last_login_at: Some(now),
                updated_at: now,
                ..linked.clone()
            })
            .await
            .unwrap();
        let stored = store
            .get_by_subject("https://idp/", "sub-a")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username.as_deref(), Some("renamed"));
        assert_eq!(stored.email.as_deref(), Some("a@example"));
        assert!(stored.last_login_at.is_some());
        assert_eq!(stored.created_at, linked.created_at);

        assert_eq!(
            reason_of(
                store
                    .record_login(identity("gone", "alice", "x", "y"))
                    .await
            ),
            reason::IDENTITY_NOT_FOUND
        );
    }

    #[tokio::test]
    async fn unlink_keeps_a_way_to_sign_in_and_rows_go_with_their_user() {
        let store = test_store().await;
        UserRepository::create(&store, user("sso-only", false))
            .await
            .unwrap();
        UserRepository::create(&store, user("other", true))
            .await
            .unwrap();
        UserOidcIdentityRepository::create(
            &store,
            identity("only", "sso-only", "https://idp/", "sub-1"),
        )
        .await
        .unwrap();

        assert_eq!(
            reason_of(store.delete_for_user("other", "only").await),
            reason::IDENTITY_NOT_FOUND,
            "another user's identity is not found"
        );
        assert_eq!(
            reason_of(store.delete_for_user("sso-only", "only").await),
            reason::LAST_SIGN_IN_METHOD
        );

        // A second issuer's account is another way in.
        UserOidcIdentityRepository::create(
            &store,
            identity("second", "sso-only", "https://idp-2/", "sub-1"),
        )
        .await
        .unwrap();
        store.delete_for_user("sso-only", "only").await.unwrap();
        assert_eq!(
            reason_of(store.delete_for_user("sso-only", "second").await),
            reason::LAST_SIGN_IN_METHOD
        );

        // So are a passkey and an active external account.
        for (setup, cleanup) in [
            (
                "INSERT INTO webauthn_credentials (id, user_id) VALUES ('pk', 'sso-only')",
                "DELETE FROM webauthn_credentials",
            ),
            (
                "INSERT INTO user_external_accounts (id, user_id, status) VALUES ('ext', 'sso-only', 'active')",
                "DELETE FROM user_external_accounts",
            ),
        ] {
            UserOidcIdentityRepository::create(
                &store,
                identity("again", "sso-only", "https://idp/", "sub-1"),
            )
            .await
            .unwrap();
            exec(&store, setup).await;
            store.delete_for_user("sso-only", "again").await.unwrap();
            exec(&store, cleanup).await;
        }
        exec(
            &store,
            "INSERT INTO user_external_accounts (id, user_id, status) VALUES ('pending', 'sso-only', 'pending_claim')",
        )
        .await;
        assert_eq!(
            reason_of(store.delete_for_user("sso-only", "second").await),
            reason::LAST_SIGN_IN_METHOD,
            "a pending invite is not a way in"
        );

        exec(&store, "DELETE FROM users WHERE id = 'sso-only'").await;
        assert_eq!(
            count(&store, "SELECT COUNT(*) AS n FROM user_oidc_identities").await,
            0,
            "identities are removed with their user"
        );
    }
}
