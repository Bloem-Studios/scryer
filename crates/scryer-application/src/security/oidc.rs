//! OpenID Connect single sign-on (authorization code flow with PKCE).
//!
//! The browser starts at `GET <base>/auth/oidc/start`, which the HTTP adapter
//! turns into [`AppUseCase::begin_oidc_authorization`] and a redirect to the
//! provider. The provider returns to `GET <base>/auth/oidc/callback`, handled by
//! [`AppUseCase::complete_oidc_authorization`]. A finished sign-in yields a
//! short-lived, single-use ticket that the login page redeems through the
//! `loginWithOidc` GraphQL mutation ([`AppUseCase::redeem_oidc_login_ticket`]),
//! so session issuance stays on the same path as every other login.
//!
//! Settings live in the encrypted system setting [`OIDC_SETTINGS_KEY`]. Provider
//! accounts are linked to Scryer users through [`UserOidcIdentityRepository`].

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::*;

/// Encrypted system setting that holds [`OidcSettings`] as JSON.
pub const OIDC_SETTINGS_KEY: &str = "auth.oidc";
/// Route that begins a sign-in or account link, relative to the base path.
pub const OIDC_START_PATH: &str = "/auth/oidc/start";
/// Route the provider redirects back to, relative to the base path.
pub const OIDC_CALLBACK_PATH: &str = "/auth/oidc/callback";
/// Cookie that binds a pending authorization to the browser that began it.
pub const OIDC_BROWSER_BINDING_COOKIE: &str = "scryer_oidc_binding";

/// Saved OpenID Connect settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OidcSettings {
    pub enabled: bool,
    /// Provider name shown on the login button ("Sign in with <name>").
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    /// Scopes requested in addition to `openid`.
    pub scopes: Vec<String>,
    /// ID-token claim that lists the user's groups.
    pub groups_claim: String,
    /// When not empty, only members of one of these groups may sign in.
    pub allowed_groups: Vec<String>,
    /// Members of one of these groups are administrators. Applied to users
    /// Scryer created from a provider account, on every sign-in.
    pub admin_groups: Vec<String>,
    /// Create a Scryer user the first time an unknown provider account signs in.
    pub auto_create_users: bool,
}

impl Default for OidcSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            display_name: "SSO".to_string(),
            issuer_url: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
            scopes: vec!["profile".to_string(), "email".to_string()],
            groups_claim: "groups".to_string(),
            allowed_groups: Vec::new(),
            admin_groups: Vec::new(),
            auto_create_users: true,
        }
    }
}

/// [`OidcSettings`] as an administrator reads them: the secret is never returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcSettingsView {
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret_set: bool,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub allowed_groups: Vec<String>,
    pub admin_groups: Vec<String>,
    pub auto_create_users: bool,
    /// Callback URL to register with the provider; `None` while no public URL is set.
    pub redirect_uri: Option<String>,
}

/// A full replacement of the saved settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcSettingsUpdate {
    pub enabled: bool,
    pub display_name: String,
    pub issuer_url: String,
    pub client_id: String,
    /// `None` keeps the saved secret; `Some("")` clears it.
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub allowed_groups: Vec<String>,
    pub admin_groups: Vec<String>,
    pub auto_create_users: bool,
}

/// What the login page needs to offer single sign-on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcLoginOption {
    pub display_name: String,
}

/// The parts of a provider's discovery document Scryer uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Client registration used for one code exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcClientConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub groups_claim: String,
}

/// One authorization-code exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcCodeExchange {
    pub config: OidcClientConfig,
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    /// The nonce sent with the authorization request; the ID token must echo it.
    pub expected_nonce: String,
}

/// Claims from an ID token that passed validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedOidcClaims {
    pub issuer: String,
    pub subject: String,
    pub preferred_username: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    /// Values of the configured groups claim; empty when the claim is absent.
    pub groups: Vec<String>,
}

/// OpenID Connect protocol client (discovery, code exchange, ID-token validation).
///
/// Failures are `AppError::validation_refused` with an [`crate::error_reasons::oidc`]
/// code: `DISCOVERY_FAILED`, `TOKEN_EXCHANGE_FAILED` or `ID_TOKEN_INVALID`.
#[async_trait]
pub trait OidcClient: Send + Sync {
    /// Reads `<issuer>/.well-known/openid-configuration`. Implementations may
    /// cache a success for a bounded time and never cache a failure.
    async fn discover(&self, issuer_url: &str) -> AppResult<OidcProviderMetadata>;

    /// Exchanges the code at the token endpoint (client_secret_post or
    /// client_secret_basic, with the PKCE verifier) and validates the returned
    /// ID token: signature against the provider's JWKS (RS256/ES256 family; never
    /// `none` or HMAC), `iss` equal to the discovered issuer, `aud` containing the
    /// client ID, `azp` when present equal to the client ID, `exp`/`iat` with a
    /// small leeway, and `nonce` equal to `expected_nonce`.
    async fn exchange_code(&self, exchange: OidcCodeExchange) -> AppResult<VerifiedOidcClaims>;
}

/// A provider account linked to a Scryer user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserOidcIdentity {
    pub id: String,
    pub user_id: String,
    pub issuer: String,
    pub subject: String,
    pub username: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// True when Scryer created the user from this identity. Only such users
    /// have their administrator status synced from provider groups.
    pub provisioned_user: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

/// Storage for [`UserOidcIdentity`] rows (table `user_oidc_identities`).
#[async_trait]
pub trait UserOidcIdentityRepository: Send + Sync {
    async fn get_by_subject(
        &self,
        issuer: &str,
        subject: &str,
    ) -> AppResult<Option<UserOidcIdentity>>;
    async fn list_by_user_id(&self, user_id: &str) -> AppResult<Vec<UserOidcIdentity>>;
    /// Links an identity to an existing user. Refuses with
    /// `OIDC_IDENTITY_LINKED_ELSEWHERE` when the (issuer, subject) pair is taken
    /// and `OIDC_ALREADY_LINKED` when the user already has an identity from the
    /// issuer; the unique indexes arbitrate, not a caller-side read.
    async fn create(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity>;
    /// Creates the user, its app permission mask and the identity in one transaction.
    async fn create_user_with_identity(
        &self,
        user: User,
        app_permissions: scryer_domain::AppPermissionMask,
        identity: UserOidcIdentity,
    ) -> AppResult<(User, UserOidcIdentity)>;
    /// Saves the profile fields and `last_login_at`/`updated_at` of an identity.
    async fn record_login(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity>;
    /// Removes one of the user's identities. Refuses with `OIDC_IDENTITY_NOT_FOUND`
    /// when it is not the user's, and with `OIDC_LAST_SIGN_IN_METHOD` when the user
    /// would be left with no password, passkey, active external account or other
    /// OIDC identity.
    async fn delete_for_user(&self, user_id: &str, identity_id: &str) -> AppResult<()>;
}

/// Result of [`AppUseCase::begin_oidc_authorization`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcAuthorizationStart {
    /// Provider authorization URL to redirect the browser to.
    pub authorization_url: String,
    /// Secret for the [`OIDC_BROWSER_BINDING_COOKIE`] cookie; the callback must present it.
    pub browser_binding: String,
}

/// What a successful callback produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcAuthorizationOutcome {
    /// Sign-in finished; the login page redeems this ticket with `loginWithOidc`.
    LoginTicket(String),
    /// The provider account was linked to this existing user.
    Linked { user_id: String },
}

/// Result of [`AppUseCase::complete_oidc_authorization`].
#[derive(Debug)]
pub struct OidcCallbackResult {
    /// Whether the pending authorization was an account link (so the adapter
    /// returns the browser to the profile page rather than the login page).
    /// False when the state was not recognised.
    pub link_flow: bool,
    pub outcome: AppResult<OidcAuthorizationOutcome>,
}

/// In-memory pending authorizations, link intents and login tickets. Bounded
/// and short-lived; a restart simply makes in-flight sign-ins start over.
#[derive(Default)]
pub struct OidcFlowStore {
    #[allow(dead_code)]
    inner: std::sync::Mutex<OidcFlowState>,
}

#[derive(Default)]
struct OidcFlowState {}

impl AppUseCase {
    /// Saved settings without the secret. Needs Manage system settings.
    pub async fn get_oidc_settings(&self, actor: &User) -> AppResult<OidcSettingsView> {
        let _ = actor;
        todo!("oidc: get_oidc_settings")
    }

    /// Validates and saves a full replacement of the settings. Needs Manage
    /// system settings. Emits a configuration-changed event.
    pub async fn update_oidc_settings(
        &self,
        actor: &User,
        update: OidcSettingsUpdate,
    ) -> AppResult<OidcSettingsView> {
        let _ = (actor, update);
        todo!("oidc: update_oidc_settings")
    }

    /// Runs discovery against `issuer_url`, or the saved issuer when `None`.
    /// Needs Manage system settings.
    pub async fn test_oidc_discovery(
        &self,
        actor: &User,
        issuer_url: Option<String>,
    ) -> AppResult<OidcProviderMetadata> {
        let _ = (actor, issuer_url);
        todo!("oidc: test_oidc_discovery")
    }

    /// The login-page option, or `None` when OIDC is off or incomplete or no
    /// public URL is set. The caller hides it when form login is off.
    pub async fn oidc_login_option(&self) -> AppResult<Option<OidcLoginOption>> {
        todo!("oidc: oidc_login_option")
    }

    /// Begins a sign-in, or an account link when `link_intent` is given (from
    /// [`Self::create_oidc_link_intent`]).
    pub async fn begin_oidc_authorization(
        &self,
        link_intent: Option<&str>,
    ) -> AppResult<OidcAuthorizationStart> {
        let _ = link_intent;
        todo!("oidc: begin_oidc_authorization")
    }

    /// Finishes the authorization the provider returned. `provider_error` is the
    /// callback's `error` parameter. Consumes the pending state in every case.
    pub async fn complete_oidc_authorization(
        &self,
        state: &str,
        code: Option<&str>,
        provider_error: Option<&str>,
        browser_binding: Option<&str>,
    ) -> OidcCallbackResult {
        let _ = (state, code, provider_error, browser_binding);
        todo!("oidc: complete_oidc_authorization")
    }

    /// Redeems a single-use login ticket for the user and the auth session
    /// version to issue the token at.
    pub async fn redeem_oidc_login_ticket(
        &self,
        ticket: &str,
    ) -> AppResult<(User, Option<String>)> {
        let _ = ticket;
        todo!("oidc: redeem_oidc_login_ticket")
    }

    /// Creates a single-use link intent for the signed-in actor and returns the
    /// start path relative to the base path (`/auth/oidc/start?link=<intent>`).
    pub async fn create_oidc_link_intent(&self, actor: &User) -> AppResult<String> {
        let _ = actor;
        todo!("oidc: create_oidc_link_intent")
    }

    /// The actor's own linked provider accounts.
    pub async fn list_oidc_identities(&self, actor: &User) -> AppResult<Vec<UserOidcIdentity>> {
        let _ = actor;
        todo!("oidc: list_oidc_identities")
    }

    /// Unlinks one of the actor's own provider accounts.
    pub async fn unlink_oidc_identity(&self, actor: &User, identity_id: &str) -> AppResult<()> {
        let _ = (actor, identity_id);
        todo!("oidc: unlink_oidc_identity")
    }
}
