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

use std::collections::{HashMap, HashSet};
use std::time::{Duration as StdDuration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
    inner: std::sync::Mutex<OidcFlowState>,
}

const PENDING_AUTHORIZATION_LIMIT: usize = 512;
const PENDING_AUTHORIZATION_TTL: StdDuration = StdDuration::from_secs(10 * 60);
const LINK_INTENT_LIMIT: usize = 256;
const LINK_INTENT_TTL: StdDuration = StdDuration::from_secs(5 * 60);
const LOGIN_TICKET_LIMIT: usize = 512;
const LOGIN_TICKET_TTL: StdDuration = StdDuration::from_secs(2 * 60);

const MAX_URL_LEN: usize = 2048;
const MAX_ID_LEN: usize = 512;
const MAX_SECRET_LEN: usize = 4096;
const MAX_DISPLAY_NAME_LEN: usize = 128;
const MAX_NAME_LEN: usize = 256;
const MAX_SCOPES: usize = 32;
const MAX_GROUPS: usize = 64;
/// Longest username Scryer derives from a provider account.
const MAX_DERIVED_USERNAME_CHARS: usize = 64;
const FALLBACK_USERNAME: &str = "oidc-user";

/// Flow secrets are looked up by their domain-separated digest, so a lookup
/// never compares the secret itself.
type FlowKey = [u8; 32];

fn flow_key(secret: &str) -> FlowKey {
    crate::helpers::blake3_identity_bytes(crate::helpers::HashDomain::OidcFlowSecret, secret)
}

#[derive(Default)]
struct OidcFlowState {
    pending: BoundedFlowMap<PendingAuthorization>,
    link_intents: BoundedFlowMap<LinkIntent>,
    tickets: BoundedFlowMap<LoginTicket>,
}

#[derive(Clone, Debug)]
struct PendingAuthorization {
    nonce: String,
    code_verifier: String,
    binding: FlowKey,
    redirect_uri: String,
    config: OidcClientConfig,
    link_user_id: Option<String>,
}

#[derive(Clone, Debug)]
struct LinkIntent {
    user_id: String,
}

#[derive(Clone, Debug)]
struct LoginTicket {
    user_id: String,
    auth_session_version: Option<String>,
}

/// Single-use entries with a lifetime and a size cap. Every insert drops the
/// expired entries and, when still full, the oldest one.
struct BoundedFlowMap<V> {
    entries: HashMap<FlowKey, (Instant, V)>,
}

impl<V> Default for BoundedFlowMap<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<V> BoundedFlowMap<V> {
    fn insert(&mut self, key: FlowKey, value: V, now: Instant, ttl: StdDuration, limit: usize) {
        self.entries
            .retain(|_, (created, _)| now.saturating_duration_since(*created) < ttl);
        while self.entries.len() >= limit {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (created, _))| *created)
                .map(|(key, _)| *key)
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, (now, value));
    }

    /// Removes the entry and returns it while it is still live.
    fn take(&mut self, key: &FlowKey, now: Instant, ttl: StdDuration) -> Option<V> {
        let (created, value) = self.entries.remove(key)?;
        (now.saturating_duration_since(created) < ttl).then_some(value)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

impl OidcFlowStore {
    fn state(&self) -> std::sync::MutexGuard<'_, OidcFlowState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn insert_pending(&self, state: &str, pending: PendingAuthorization, now: Instant) {
        self.state().pending.insert(
            flow_key(state),
            pending,
            now,
            PENDING_AUTHORIZATION_TTL,
            PENDING_AUTHORIZATION_LIMIT,
        );
    }

    fn take_pending(&self, state: &str, now: Instant) -> Option<PendingAuthorization> {
        self.state()
            .pending
            .take(&flow_key(state), now, PENDING_AUTHORIZATION_TTL)
    }

    fn insert_link_intent(&self, intent: &str, user_id: String, now: Instant) {
        self.state().link_intents.insert(
            flow_key(intent),
            LinkIntent { user_id },
            now,
            LINK_INTENT_TTL,
            LINK_INTENT_LIMIT,
        );
    }

    fn take_link_intent(&self, intent: &str, now: Instant) -> Option<LinkIntent> {
        self.state()
            .link_intents
            .take(&flow_key(intent), now, LINK_INTENT_TTL)
    }

    fn insert_ticket(&self, ticket: &str, value: LoginTicket, now: Instant) {
        self.state().tickets.insert(
            flow_key(ticket),
            value,
            now,
            LOGIN_TICKET_TTL,
            LOGIN_TICKET_LIMIT,
        );
    }

    fn take_ticket(&self, ticket: &str, now: Instant) -> Option<LoginTicket> {
        self.state()
            .tickets
            .take(&flow_key(ticket), now, LOGIN_TICKET_TTL)
    }
}

fn refused(reason: &'static str, message: &str) -> AppError {
    AppError::validation_refused(reason, message.to_string())
}

fn settings_invalid(message: &str) -> AppError {
    refused(crate::error_reasons::oidc::SETTINGS_INVALID, message)
}

fn state_invalid() -> AppError {
    refused(
        crate::error_reasons::oidc::STATE_INVALID,
        "the sign-in request is unknown, already used or expired, or began in another browser",
    )
}

fn not_configured() -> AppError {
    refused(
        crate::error_reasons::oidc::NOT_CONFIGURED,
        "OpenID Connect sign-in is not configured",
    )
}

fn account_disabled() -> AppError {
    refused(
        crate::error_reasons::oidc::ACCOUNT_DISABLED,
        "this Scryer user may not sign in",
    )
}

/// 32 random bytes, base64url without padding.
fn random_flow_secret() -> AppResult<String> {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| {
        refused(
            crate::error_reasons::oidc::START_FAILED,
            "could not start the sign-in",
        )
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// RFC 6749 §3.3 `scope-token`: printable ASCII other than space, `"` and `\`.
fn is_scope_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

fn validate_issuer_url(value: &str) -> AppResult<()> {
    let invalid = || {
        refused(
            crate::error_reasons::oidc::ISSUER_URL_INVALID,
            "the issuer URL must be an absolute http or https URL without credentials, query or fragment",
        )
    };
    if value.len() > MAX_URL_LEN {
        return Err(invalid());
    }
    let url = url::Url::parse(value).map_err(|_| invalid())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

/// Trims, drops empty and duplicate entries and bounds a group list.
fn normalize_groups(groups: Vec<String>, label: &str) -> AppResult<Vec<String>> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for group in groups {
        let group = group.trim();
        if group.is_empty() {
            continue;
        }
        if group.chars().count() > MAX_NAME_LEN || has_control_chars(group) {
            return Err(settings_invalid(&format!(
                "a group in {label} is too long or holds control characters"
            )));
        }
        if seen.insert(group.to_string()) {
            normalized.push(group.to_string());
        }
    }
    if normalized.len() > MAX_GROUPS {
        return Err(settings_invalid(&format!(
            "{label} may list at most {MAX_GROUPS} groups"
        )));
    }
    Ok(normalized)
}

/// Validates an update and returns the settings to save. `saved_secret` is
/// kept when the update leaves the secret out.
fn validated_settings(update: OidcSettingsUpdate, saved_secret: &str) -> AppResult<OidcSettings> {
    let display_name = update.display_name.trim().to_string();
    let issuer_url = update.issuer_url.trim().to_string();
    let client_id = update.client_id.trim().to_string();
    let client_secret = match update.client_secret {
        Some(secret) => secret.trim().to_string(),
        None => saved_secret.to_string(),
    };
    let groups_claim = update.groups_claim.trim().to_string();

    if display_name.chars().count() > MAX_DISPLAY_NAME_LEN || has_control_chars(&display_name) {
        return Err(settings_invalid(
            "the display name is too long or holds control characters",
        ));
    }
    if client_id.len() > MAX_ID_LEN || has_control_chars(&client_id) {
        return Err(settings_invalid(
            "the client ID is too long or holds control characters",
        ));
    }
    if client_secret.len() > MAX_SECRET_LEN || has_control_chars(&client_secret) {
        return Err(settings_invalid(
            "the client secret is too long or holds control characters",
        ));
    }
    if groups_claim.is_empty()
        || groups_claim.chars().count() > MAX_NAME_LEN
        || has_control_chars(&groups_claim)
    {
        return Err(settings_invalid(
            "the groups claim must be a claim name of at most 256 characters",
        ));
    }

    let mut scopes = Vec::new();
    let mut seen_scopes = HashSet::new();
    for scope in update.scopes {
        let scope = scope.trim();
        if scope.is_empty() || scope == "openid" {
            continue;
        }
        if scope.len() > MAX_NAME_LEN || !is_scope_token(scope) {
            return Err(settings_invalid(
                "a scope must be a single OAuth scope token without spaces",
            ));
        }
        if seen_scopes.insert(scope.to_string()) {
            scopes.push(scope.to_string());
        }
    }
    if scopes.len() > MAX_SCOPES {
        return Err(settings_invalid(&format!(
            "at most {MAX_SCOPES} scopes may be requested"
        )));
    }
    let allowed_groups = normalize_groups(update.allowed_groups, "allowed groups")?;
    let admin_groups = normalize_groups(update.admin_groups, "administrator groups")?;

    if update.enabled && (issuer_url.is_empty() || client_id.is_empty() || display_name.is_empty())
    {
        return Err(refused(
            crate::error_reasons::oidc::SETTINGS_INCOMPLETE,
            "turning OpenID Connect on needs an issuer URL, a client ID and a display name",
        ));
    }
    if !issuer_url.is_empty() {
        validate_issuer_url(&issuer_url)?;
    }

    Ok(OidcSettings {
        enabled: update.enabled,
        display_name,
        issuer_url,
        client_id,
        client_secret,
        scopes,
        groups_claim,
        allowed_groups,
        admin_groups,
        auto_create_users: update.auto_create_users,
    })
}

fn settings_are_usable(settings: &OidcSettings) -> bool {
    settings.enabled && !settings.issuer_url.is_empty() && !settings.client_id.is_empty()
}

fn in_any_group(groups: &[String], wanted: &[String]) -> bool {
    groups.iter().any(|group| wanted.contains(group))
}

/// Applies a username derived from a provider account the way local
/// usernames are normalized, and bounds its length.
fn derived_username_base(claims: &VerifiedOidcClaims) -> String {
    let candidates = [
        claims.preferred_username.as_deref(),
        claims
            .email
            .as_deref()
            .and_then(|email| email.split('@').next()),
    ];
    candidates
        .into_iter()
        .flatten()
        .map(|candidate| {
            AppUseCase::normalize_local_username(candidate)
                .chars()
                .filter(|ch| !ch.is_control())
                .take(MAX_DERIVED_USERNAME_CHARS)
                .collect::<String>()
                .trim()
                .to_string()
        })
        .find(|candidate| !candidate.is_empty())
        .unwrap_or_else(|| FALLBACK_USERNAME.to_string())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

impl AppUseCase {
    async fn load_oidc_settings(&self) -> AppResult<OidcSettings> {
        Ok(self
            .read_setting_json_value::<OidcSettings>(OIDC_SETTINGS_KEY, None)
            .await?
            .unwrap_or_default())
    }

    /// The callback URL to register with the provider: the public URL's
    /// origin, then its path (which already holds the base path when it has
    /// one) or else the base path, then the callback route.
    fn oidc_redirect_uri(&self) -> Option<String> {
        let runtime = self.public_url_runtime();
        let url = runtime.snapshot().url()?;
        let origin = url.origin().ascii_serialization();
        let path = url.path().trim_end_matches('/');
        let base_path = if path.is_empty() {
            runtime
                .addressing()
                .base_path
                .trim_end_matches('/')
                .to_string()
        } else {
            path.to_string()
        };
        Some(format!("{origin}{base_path}{OIDC_CALLBACK_PATH}"))
    }

    fn oidc_settings_view(&self, settings: &OidcSettings) -> OidcSettingsView {
        OidcSettingsView {
            enabled: settings.enabled,
            display_name: settings.display_name.clone(),
            issuer_url: settings.issuer_url.clone(),
            client_id: settings.client_id.clone(),
            client_secret_set: !settings.client_secret.is_empty(),
            scopes: settings.scopes.clone(),
            groups_claim: settings.groups_claim.clone(),
            allowed_groups: settings.allowed_groups.clone(),
            admin_groups: settings.admin_groups.clone(),
            auto_create_users: settings.auto_create_users,
            redirect_uri: self.oidc_redirect_uri(),
        }
    }

    /// Usable settings and the callback URL, or the refusal that explains why
    /// a flow cannot start.
    async fn usable_oidc_settings(&self) -> AppResult<(OidcSettings, String)> {
        let settings = self.load_oidc_settings().await?;
        if !settings_are_usable(&settings) {
            return Err(not_configured());
        }
        let redirect_uri = self.oidc_redirect_uri().ok_or_else(|| {
            refused(
                crate::error_reasons::oidc::PUBLIC_URL_REQUIRED,
                "set a public URL before using OpenID Connect sign-in",
            )
        })?;
        Ok((settings, redirect_uri))
    }

    /// Saved settings without the secret. Needs Manage system settings.
    pub async fn get_oidc_settings(&self, actor: &User) -> AppResult<OidcSettingsView> {
        self.require_app_permission(actor, scryer_domain::AppPermission::ManageSystemSettings)
            .await?;
        let settings = self.load_oidc_settings().await?;
        Ok(self.oidc_settings_view(&settings))
    }

    /// Validates and saves a full replacement of the settings. Needs Manage
    /// system settings. Emits a configuration-changed event.
    pub async fn update_oidc_settings(
        &self,
        actor: &User,
        update: OidcSettingsUpdate,
    ) -> AppResult<OidcSettingsView> {
        self.require_app_permission(actor, scryer_domain::AppPermission::ManageSystemSettings)
            .await?;
        let saved = self.load_oidc_settings().await?;
        let settings = validated_settings(update, &saved.client_secret)?;
        self.upsert_system_setting_json(OIDC_SETTINGS_KEY, &settings, Some(actor.id.clone()))
            .await?;
        self.emit_configuration_changed_event(
            actor,
            "oidc_settings",
            None,
            scryer_domain::ConfigurationChangeAction::Updated,
        )
        .await;
        Ok(self.oidc_settings_view(&settings))
    }

    /// Runs discovery against `issuer_url`, or the saved issuer when `None`.
    /// Needs Manage system settings.
    pub async fn test_oidc_discovery(
        &self,
        actor: &User,
        issuer_url: Option<String>,
    ) -> AppResult<OidcProviderMetadata> {
        self.require_app_permission(actor, scryer_domain::AppPermission::ManageSystemSettings)
            .await?;
        let issuer_url = match issuer_url
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
        {
            Some(value) => value,
            None => self.load_oidc_settings().await?.issuer_url,
        };
        if issuer_url.is_empty() {
            return Err(not_configured());
        }
        validate_issuer_url(&issuer_url)?;
        self.services
            .integrations
            .oidc_client
            .discover(&issuer_url)
            .await
    }

    /// The login-page option, or `None` when OIDC is off or incomplete or no
    /// public URL is set. The caller hides it when form login is off.
    pub async fn oidc_login_option(&self) -> AppResult<Option<OidcLoginOption>> {
        let settings = self.load_oidc_settings().await?;
        if !settings_are_usable(&settings) || self.oidc_redirect_uri().is_none() {
            return Ok(None);
        }
        Ok(Some(OidcLoginOption {
            display_name: settings.display_name,
        }))
    }

    /// Begins a sign-in, or an account link when `link_intent` is given (from
    /// [`Self::create_oidc_link_intent`]).
    pub async fn begin_oidc_authorization(
        &self,
        link_intent: Option<&str>,
    ) -> AppResult<OidcAuthorizationStart> {
        let (settings, redirect_uri) = self.usable_oidc_settings().await?;
        let flows = &self.runtime.security.oidc_flows;
        let link_user_id = match link_intent {
            Some(intent) => Some(
                flows
                    .take_link_intent(intent, Instant::now())
                    .ok_or_else(|| {
                        refused(
                            crate::error_reasons::oidc::LINK_INTENT_INVALID,
                            "the account-link request is unknown, already used or expired",
                        )
                    })?
                    .user_id,
            ),
            None => None,
        };
        let metadata = self
            .services
            .integrations
            .oidc_client
            .discover(&settings.issuer_url)
            .await?;

        let state = random_flow_secret()?;
        let nonce = random_flow_secret()?;
        let code_verifier = random_flow_secret()?;
        let browser_binding = random_flow_secret()?;
        let code_challenge = crate::oauth::pkce_s256_challenge(&code_verifier);

        let mut authorization_url =
            url::Url::parse(&metadata.authorization_endpoint).map_err(|_| {
                refused(
                    crate::error_reasons::oidc::DISCOVERY_FAILED,
                    "the provider's authorization endpoint is not a valid URL",
                )
            })?;
        let scope = std::iter::once("openid")
            .chain(settings.scopes.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        authorization_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &settings.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        flows.insert_pending(
            &state,
            PendingAuthorization {
                nonce,
                code_verifier,
                binding: flow_key(&browser_binding),
                redirect_uri,
                config: OidcClientConfig {
                    issuer_url: settings.issuer_url,
                    client_id: settings.client_id,
                    client_secret: settings.client_secret,
                    groups_claim: settings.groups_claim,
                },
                link_user_id,
            },
            Instant::now(),
        );

        Ok(OidcAuthorizationStart {
            authorization_url: authorization_url.into(),
            browser_binding,
        })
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
        let Some(pending) = self
            .runtime
            .security
            .oidc_flows
            .take_pending(state, Instant::now())
        else {
            return OidcCallbackResult {
                link_flow: false,
                outcome: Err(state_invalid()),
            };
        };
        let link_flow = pending.link_user_id.is_some();
        let outcome = self
            .finish_oidc_authorization(pending, code, provider_error, browser_binding)
            .await;
        OidcCallbackResult { link_flow, outcome }
    }

    async fn finish_oidc_authorization(
        &self,
        pending: PendingAuthorization,
        code: Option<&str>,
        provider_error: Option<&str>,
        browser_binding: Option<&str>,
    ) -> AppResult<OidcAuthorizationOutcome> {
        // blake3::Hash compares in constant time.
        let binding_matches = browser_binding.is_some_and(|binding| {
            blake3::Hash::from(flow_key(binding)) == blake3::Hash::from(pending.binding)
        });
        if !binding_matches {
            return Err(state_invalid());
        }
        if provider_error.is_some_and(|error| !error.trim().is_empty()) {
            return Err(refused(
                crate::error_reasons::oidc::PROVIDER_ERROR,
                "the provider refused or cancelled the sign-in",
            ));
        }
        let Some(code) = code.map(str::trim).filter(|code| !code.is_empty()) else {
            return Err(state_invalid());
        };

        let claims = self
            .services
            .integrations
            .oidc_client
            .exchange_code(OidcCodeExchange {
                config: pending.config.clone(),
                code: code.to_string(),
                redirect_uri: pending.redirect_uri.clone(),
                code_verifier: pending.code_verifier.clone(),
                expected_nonce: pending.nonce.clone(),
            })
            .await?;
        let issuer = if claims.issuer.trim().is_empty() {
            pending.config.issuer_url.clone()
        } else {
            claims.issuer.clone()
        };
        if claims.subject.trim().is_empty() {
            return Err(refused(
                crate::error_reasons::oidc::ID_TOKEN_INVALID,
                "the provider's ID token has no subject",
            ));
        }

        // Group policy follows the settings as they are now, not as they were
        // when the sign-in began.
        let settings = self.load_oidc_settings().await?;
        if !settings_are_usable(&settings) {
            return Err(not_configured());
        }
        if !settings.allowed_groups.is_empty()
            && !in_any_group(&claims.groups, &settings.allowed_groups)
        {
            return Err(refused(
                crate::error_reasons::oidc::GROUP_NOT_ALLOWED,
                "this account is not in a group allowed to sign in",
            ));
        }

        match pending.link_user_id {
            Some(user_id) => self.link_oidc_identity(user_id, issuer, claims).await,
            None => self.login_oidc_identity(&settings, issuer, claims).await,
        }
    }

    async fn link_oidc_identity(
        &self,
        user_id: String,
        issuer: String,
        claims: VerifiedOidcClaims,
    ) -> AppResult<OidcAuthorizationOutcome> {
        let user = self.services.identity.users.get_by_id(&user_id).await?;
        if !user.is_some_and(|user| user.login_status().is_enabled()) {
            return Err(account_disabled());
        }
        let now = Utc::now();
        self.services
            .identity
            .oidc_identities
            .create(UserOidcIdentity {
                id: scryer_domain::Id::new().0,
                user_id: user_id.clone(),
                issuer,
                subject: claims.subject,
                username: non_empty(claims.preferred_username),
                email: non_empty(claims.email),
                display_name: non_empty(claims.name),
                provisioned_user: false,
                created_at: now,
                updated_at: now,
                last_login_at: None,
            })
            .await?;
        Ok(OidcAuthorizationOutcome::Linked { user_id })
    }

    async fn login_oidc_identity(
        &self,
        settings: &OidcSettings,
        issuer: String,
        claims: VerifiedOidcClaims,
    ) -> AppResult<OidcAuthorizationOutcome> {
        let identities = &self.services.identity.oidc_identities;
        let is_admin = in_any_group(&claims.groups, &settings.admin_groups);
        let user = match identities.get_by_subject(&issuer, &claims.subject).await? {
            Some(identity) => {
                self.sign_in_linked_oidc_identity(settings, identity, &claims, is_admin)
                    .await?
            }
            None if !settings.auto_create_users => {
                return Err(refused(
                    crate::error_reasons::oidc::ACCOUNT_NOT_PROVISIONED,
                    "no Scryer user is linked to this account",
                ));
            }
            None => match self
                .create_oidc_provisioned_user(issuer.clone(), &claims, is_admin)
                .await
            {
                Ok(user) => user,
                // Another sign-in of the same account created the user first.
                Err(error)
                    if error.validation_reason()
                        == Some(crate::error_reasons::oidc::IDENTITY_LINKED_ELSEWHERE) =>
                {
                    let identity = identities
                        .get_by_subject(&issuer, &claims.subject)
                        .await?
                        .ok_or(error)?;
                    self.sign_in_linked_oidc_identity(settings, identity, &claims, is_admin)
                        .await?
                }
                Err(error) => return Err(error),
            },
        };

        let auth_session_version = self
            .services
            .identity
            .users
            .auth_session_version(&user.id)
            .await?;
        self.cache_jwt_signing_key(&user).await?;
        let ticket = random_flow_secret()?;
        self.runtime.security.oidc_flows.insert_ticket(
            &ticket,
            LoginTicket {
                user_id: user.id,
                auth_session_version,
            },
            Instant::now(),
        );
        Ok(OidcAuthorizationOutcome::LoginTicket(ticket))
    }

    async fn sign_in_linked_oidc_identity(
        &self,
        settings: &OidcSettings,
        identity: UserOidcIdentity,
        claims: &VerifiedOidcClaims,
        is_admin: bool,
    ) -> AppResult<User> {
        let user = self
            .services
            .identity
            .users
            .get_by_id(&identity.user_id)
            .await?
            .filter(|user| user.login_status().is_enabled())
            .ok_or_else(account_disabled)?;

        let now = Utc::now();
        let sync_admin = identity.provisioned_user && !settings.admin_groups.is_empty();
        self.services
            .identity
            .oidc_identities
            .record_login(UserOidcIdentity {
                username: non_empty(claims.preferred_username.clone()),
                email: non_empty(claims.email.clone()),
                display_name: non_empty(claims.name.clone()),
                last_login_at: Some(now),
                updated_at: now,
                ..identity
            })
            .await?;

        if sync_admin {
            let wanted = if is_admin {
                scryer_domain::UserAuthorization::full_admin().app
            } else {
                scryer_domain::AppPermissionMask::NONE
            };
            let libraries = &self.services.catalog.libraries;
            if libraries.app_permission_mask_for_user(&user.id).await? != wanted {
                libraries
                    .set_app_permission_mask_for_user(&user.id, wanted)
                    .await?;
                self.evict_cached_jwt_signing_key(&user.id).await;
                self.refresh_cached_jwt_signing_key(&user).await?;
            }
        }
        Ok(user)
    }

    async fn create_oidc_provisioned_user(
        &self,
        issuer: String,
        claims: &VerifiedOidcClaims,
        is_admin: bool,
    ) -> AppResult<User> {
        let username = self.unique_oidc_username(claims).await?;
        let user = User {
            id: scryer_domain::Id::new().0,
            username,
            password_hash: None,
            password_change_required: false,
            account_kind: scryer_domain::UserAccountKind::ExternalAutoProvisioned,
            authorization: Default::default(),
        };
        let app_permissions = if is_admin {
            scryer_domain::UserAuthorization::full_admin().app
        } else {
            scryer_domain::AppPermissionMask::NONE
        };
        let now = Utc::now();
        let (user, _) = self
            .services
            .identity
            .oidc_identities
            .create_user_with_identity(
                user.clone(),
                app_permissions,
                UserOidcIdentity {
                    id: scryer_domain::Id::new().0,
                    user_id: user.id.clone(),
                    issuer,
                    subject: claims.subject.clone(),
                    username: non_empty(claims.preferred_username.clone()),
                    email: non_empty(claims.email.clone()),
                    display_name: non_empty(claims.name.clone()),
                    provisioned_user: true,
                    created_at: now,
                    updated_at: now,
                    last_login_at: Some(now),
                },
            )
            .await?;
        Ok(user)
    }

    /// A free username from the provider account: its preferred username, else
    /// the local part of its email, else `oidc-user`. A taken or reserved name
    /// gets a numeric suffix, then a random one. Never matches an existing
    /// user. The number of lookups is fixed.
    async fn unique_oidc_username(&self, claims: &VerifiedOidcClaims) -> AppResult<String> {
        let base = derived_username_base(claims);
        let mut candidates = vec![base.clone(), format!("{base}-2"), format!("{base}-3")];
        for _ in 0..2 {
            let mut bytes = [0u8; 3];
            if aws_lc_rs::rand::fill(&mut bytes).is_ok() {
                candidates.push(format!(
                    "{base}-{:02x}{:02x}{:02x}",
                    bytes[0], bytes[1], bytes[2]
                ));
            }
        }
        for candidate in candidates {
            if Self::is_reserved_local_username(&candidate)
                || Self::is_default_admin_username(&candidate)
            {
                continue;
            }
            if self
                .services
                .identity
                .users
                .get_by_username(&candidate)
                .await?
                .is_none()
            {
                return Ok(candidate);
            }
        }
        Err(refused(
            crate::error_reasons::oidc::USERNAME_UNAVAILABLE,
            "no free Scryer username could be derived for this account",
        ))
    }

    /// Redeems a single-use login ticket for the user and the auth session
    /// version to issue the token at.
    pub async fn redeem_oidc_login_ticket(
        &self,
        ticket: &str,
    ) -> AppResult<(User, Option<String>)> {
        let ticket = self
            .runtime
            .security
            .oidc_flows
            .take_ticket(ticket, Instant::now())
            .ok_or_else(|| {
                refused(
                    crate::error_reasons::oidc::TICKET_INVALID,
                    "the sign-in ticket is unknown, already used or expired",
                )
            })?;
        let user = self
            .services
            .identity
            .users
            .get_by_id(&ticket.user_id)
            .await?
            .filter(|user| user.login_status().is_enabled())
            .ok_or_else(account_disabled)?;
        Ok((user, ticket.auth_session_version))
    }

    /// Creates a single-use link intent for the signed-in actor and returns the
    /// start path relative to the base path (`/auth/oidc/start?link=<intent>`).
    pub async fn create_oidc_link_intent(&self, actor: &User) -> AppResult<String> {
        self.require_actor_capability(actor, scryer_domain::ActorCapability::ManageOwnAccount)
            .await?;
        self.usable_oidc_settings().await?;
        let intent = random_flow_secret()?;
        self.runtime.security.oidc_flows.insert_link_intent(
            &intent,
            actor.id.clone(),
            Instant::now(),
        );
        Ok(format!("{OIDC_START_PATH}?link={intent}"))
    }

    /// The actor's own linked provider accounts.
    pub async fn list_oidc_identities(&self, actor: &User) -> AppResult<Vec<UserOidcIdentity>> {
        self.require_actor_capability(actor, scryer_domain::ActorCapability::ManageOwnAccount)
            .await?;
        self.services
            .identity
            .oidc_identities
            .list_by_user_id(&actor.id)
            .await
    }

    /// Unlinks one of the actor's own provider accounts.
    pub async fn unlink_oidc_identity(&self, actor: &User, identity_id: &str) -> AppResult<()> {
        self.require_actor_capability(actor, scryer_domain::ActorCapability::ManageOwnAccount)
            .await?;
        self.services
            .identity
            .oidc_identities
            .delete_for_user(&actor.id, identity_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error_reasons::oidc as reason;
    use crate::lib_tests::bootstrap;
    use crate::public_url::{InstanceAddressing, PublicUrlPolicy};

    const ISSUER: &str = "https://idp.example/application/o/scryer/";

    #[derive(Default)]
    struct FakeOidcClient {
        claims: std::sync::Mutex<VerifiedOidcClaims>,
        exchanges: std::sync::Mutex<Vec<OidcCodeExchange>>,
    }

    impl FakeOidcClient {
        fn answer(&self, subject: &str, username: Option<&str>, groups: &[&str]) {
            *self.claims.lock().unwrap() = VerifiedOidcClaims {
                issuer: ISSUER.to_string(),
                subject: subject.to_string(),
                preferred_username: username.map(str::to_string),
                email: Some(format!("{subject}@mail.example")),
                email_verified: Some(true),
                name: Some(format!("Name {subject}")),
                groups: groups.iter().map(|group| group.to_string()).collect(),
            };
        }
    }

    #[async_trait]
    impl OidcClient for FakeOidcClient {
        async fn discover(&self, issuer_url: &str) -> AppResult<OidcProviderMetadata> {
            Ok(OidcProviderMetadata {
                issuer: issuer_url.to_string(),
                authorization_endpoint: "https://idp.example/authorize?tenant=main".to_string(),
                token_endpoint: "https://idp.example/token".to_string(),
                jwks_uri: "https://idp.example/jwks".to_string(),
            })
        }

        async fn exchange_code(&self, exchange: OidcCodeExchange) -> AppResult<VerifiedOidcClaims> {
            self.exchanges.lock().unwrap().push(exchange);
            Ok(self.claims.lock().unwrap().clone())
        }
    }

    /// Mirrors the SQL store's unique indexes and writes users and masks
    /// through the app's own repositories.
    struct FakeIdentityRepo {
        rows: std::sync::Mutex<Vec<UserOidcIdentity>>,
        users: Arc<dyn UserRepository>,
        libraries: Arc<dyn LibraryRepository>,
    }

    impl FakeIdentityRepo {
        fn conflict(&self, identity: &UserOidcIdentity) -> Option<AppError> {
            let rows = self.rows.lock().unwrap();
            if let Some(row) = rows
                .iter()
                .find(|row| row.issuer == identity.issuer && row.subject == identity.subject)
            {
                return Some(if row.user_id == identity.user_id {
                    refused(reason::ALREADY_LINKED, "already linked")
                } else {
                    refused(reason::IDENTITY_LINKED_ELSEWHERE, "linked elsewhere")
                });
            }
            rows.iter()
                .any(|row| row.user_id == identity.user_id && row.issuer == identity.issuer)
                .then(|| refused(reason::ALREADY_LINKED, "already linked"))
        }
    }

    #[async_trait]
    impl UserOidcIdentityRepository for FakeIdentityRepo {
        async fn get_by_subject(
            &self,
            issuer: &str,
            subject: &str,
        ) -> AppResult<Option<UserOidcIdentity>> {
            Ok(self
                .rows
                .lock()
                .unwrap()
                .iter()
                .find(|row| row.issuer == issuer && row.subject == subject)
                .cloned())
        }

        async fn list_by_user_id(&self, user_id: &str) -> AppResult<Vec<UserOidcIdentity>> {
            Ok(self
                .rows
                .lock()
                .unwrap()
                .iter()
                .filter(|row| row.user_id == user_id)
                .cloned()
                .collect())
        }

        async fn create(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
            if let Some(error) = self.conflict(&identity) {
                return Err(error);
            }
            self.rows.lock().unwrap().push(identity.clone());
            Ok(identity)
        }

        async fn create_user_with_identity(
            &self,
            user: User,
            app_permissions: scryer_domain::AppPermissionMask,
            identity: UserOidcIdentity,
        ) -> AppResult<(User, UserOidcIdentity)> {
            if let Some(error) = self.conflict(&identity) {
                return Err(error);
            }
            let user = self.users.create(user).await?;
            self.libraries
                .set_app_permission_mask_for_user(&user.id, app_permissions)
                .await?;
            self.rows.lock().unwrap().push(identity.clone());
            Ok((user, identity))
        }

        async fn record_login(&self, identity: UserOidcIdentity) -> AppResult<UserOidcIdentity> {
            let mut rows = self.rows.lock().unwrap();
            let row = rows
                .iter_mut()
                .find(|row| row.id == identity.id)
                .expect("recorded identity exists");
            *row = identity.clone();
            Ok(identity)
        }

        async fn delete_for_user(&self, user_id: &str, identity_id: &str) -> AppResult<()> {
            let mut rows = self.rows.lock().unwrap();
            let before = rows.len();
            rows.retain(|row| !(row.id == identity_id && row.user_id == user_id));
            if rows.len() == before {
                return Err(AppError::not_found_reason(
                    reason::IDENTITY_NOT_FOUND,
                    "not found",
                ));
            }
            Ok(())
        }
    }

    struct Fixture {
        app: AppUseCase,
        admin: User,
        client: Arc<FakeOidcClient>,
        identities: Arc<FakeIdentityRepo>,
    }

    fn enabled_settings() -> OidcSettings {
        OidcSettings {
            enabled: true,
            display_name: "Authentik".to_string(),
            issuer_url: ISSUER.to_string(),
            client_id: "scryer".to_string(),
            client_secret: "secret".to_string(),
            admin_groups: vec!["scryer-admins".to_string()],
            ..OidcSettings::default()
        }
    }

    async fn fixture(settings: OidcSettings) -> Fixture {
        let (app, admin) = bootstrap();
        let client = Arc::new(FakeOidcClient::default());
        let identities = Arc::new(FakeIdentityRepo {
            rows: Default::default(),
            users: app.services.identity.users.clone(),
            libraries: app.services.catalog.libraries.clone(),
        });
        let app = app.with_test_overrides(|services| {
            services
                .with_oidc_client(client.clone() as Arc<dyn OidcClient>)
                .with_oidc_identity_store(identities.clone() as Arc<dyn UserOidcIdentityRepository>)
        });
        app.services
            .identity
            .users
            .create(admin.clone())
            .await
            .expect("store admin");
        app.install_public_url(
            PublicUrlPolicy::new(None, Some("https://scryer.example/")),
            InstanceAddressing::default(),
        );
        app.upsert_system_setting_json(OIDC_SETTINGS_KEY, &settings, None)
            .await
            .expect("save settings");
        Fixture {
            app,
            admin,
            client,
            identities,
        }
    }

    fn query_param(url: &str, name: &str) -> Option<String> {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    async fn sign_in(app: &AppUseCase, link: Option<&str>) -> OidcCallbackResult {
        let start = app.begin_oidc_authorization(link).await.expect("begin");
        let state = query_param(&start.authorization_url, "state").expect("state");
        app.complete_oidc_authorization(&state, Some("code"), None, Some(&start.browser_binding))
            .await
    }

    async fn sign_in_ticket(app: &AppUseCase) -> AppResult<String> {
        match sign_in(app, None).await.outcome? {
            OidcAuthorizationOutcome::LoginTicket(ticket) => Ok(ticket),
            other => panic!("expected a login ticket, got {other:?}"),
        }
    }

    fn reason_of<T: std::fmt::Debug>(result: AppResult<T>) -> &'static str {
        let error = result.expect_err("expected a refusal");
        error
            .validation_reason()
            .or(match &error {
                AppError::NotFoundReason { reason, .. } => Some(*reason),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no reason on {error:?}"))
    }

    async fn app_mask(app: &AppUseCase, user_id: &str) -> scryer_domain::AppPermissionMask {
        app.services
            .catalog
            .libraries
            .app_permission_mask_for_user(user_id)
            .await
            .unwrap()
    }

    fn update_from(settings: &OidcSettings) -> OidcSettingsUpdate {
        OidcSettingsUpdate {
            enabled: settings.enabled,
            display_name: settings.display_name.clone(),
            issuer_url: settings.issuer_url.clone(),
            client_id: settings.client_id.clone(),
            client_secret: None,
            scopes: settings.scopes.clone(),
            groups_claim: settings.groups_claim.clone(),
            allowed_groups: settings.allowed_groups.clone(),
            admin_groups: settings.admin_groups.clone(),
            auto_create_users: settings.auto_create_users,
        }
    }

    #[test]
    fn settings_validation_normalizes_and_refuses_with_reasons() {
        let base = update_from(&enabled_settings());

        let mut update = base.clone();
        update.display_name = "  Authentik ".into();
        update.scopes = vec![
            " profile".into(),
            "openid".into(),
            "".into(),
            "email".into(),
            "profile".into(),
            "groups".into(),
        ];
        update.allowed_groups = vec![" family ".into(), "family".into(), " ".into()];
        let saved = validated_settings(update, "saved-secret").unwrap();
        assert_eq!(saved.display_name, "Authentik");
        assert_eq!(saved.scopes, ["profile", "email", "groups"]);
        assert_eq!(saved.allowed_groups, ["family"]);
        assert_eq!(saved.client_secret, "saved-secret", "None keeps the secret");

        let mut update = base.clone();
        update.client_secret = Some("".into());
        assert_eq!(
            validated_settings(update, "saved").unwrap().client_secret,
            ""
        );

        for incomplete in [
            OidcSettingsUpdate {
                issuer_url: " ".into(),
                ..base.clone()
            },
            OidcSettingsUpdate {
                client_id: "".into(),
                ..base.clone()
            },
            OidcSettingsUpdate {
                display_name: "".into(),
                ..base.clone()
            },
        ] {
            assert_eq!(
                reason_of(validated_settings(incomplete, "")),
                reason::SETTINGS_INCOMPLETE
            );
        }
        let mut disabled = base.clone();
        disabled.enabled = false;
        disabled.issuer_url = String::new();
        assert!(validated_settings(disabled, "").is_ok(), "off may be empty");

        for issuer in [
            "ftp://idp.example/",
            "https://user:pw@idp.example/",
            "https://idp.example/?a=b",
            "https://idp.example/#frag",
            "idp.example",
        ] {
            let mut update = base.clone();
            update.issuer_url = issuer.into();
            assert_eq!(
                reason_of(validated_settings(update, "")),
                reason::ISSUER_URL_INVALID,
                "{issuer}"
            );
        }

        let invalid = [
            OidcSettingsUpdate {
                scopes: vec!["two words".into()],
                ..base.clone()
            },
            OidcSettingsUpdate {
                scopes: vec!["quote\"".into()],
                ..base.clone()
            },
            OidcSettingsUpdate {
                scopes: (0..33).map(|n| format!("s{n}")).collect(),
                ..base.clone()
            },
            OidcSettingsUpdate {
                groups_claim: " ".into(),
                ..base.clone()
            },
            OidcSettingsUpdate {
                admin_groups: (0..65).map(|n| format!("g{n}")).collect(),
                ..base.clone()
            },
            OidcSettingsUpdate {
                allowed_groups: vec!["x".repeat(257)],
                ..base.clone()
            },
            OidcSettingsUpdate {
                client_id: "c".repeat(513),
                ..base.clone()
            },
            OidcSettingsUpdate {
                client_secret: Some("s".repeat(4097)),
                ..base.clone()
            },
        ];
        for update in invalid {
            assert_eq!(
                reason_of(validated_settings(update, "")),
                reason::SETTINGS_INVALID
            );
        }
    }

    #[tokio::test]
    async fn settings_round_trip_hides_the_secret_and_keeps_or_clears_it() {
        let Fixture { app, admin, .. } = fixture(OidcSettings::default()).await;
        let view = app.get_oidc_settings(&admin).await.unwrap();
        assert!(!view.enabled && !view.client_secret_set);
        assert_eq!(
            view.redirect_uri.as_deref(),
            Some("https://scryer.example/auth/oidc/callback")
        );

        let mut update = update_from(&enabled_settings());
        update.client_secret = Some(" top-secret ".into());
        let view = app
            .update_oidc_settings(&admin, update.clone())
            .await
            .unwrap();
        assert!(view.client_secret_set);
        assert_eq!(
            app.load_oidc_settings().await.unwrap().client_secret,
            "top-secret"
        );

        update.client_secret = None;
        update.display_name = "SSO".into();
        app.update_oidc_settings(&admin, update.clone())
            .await
            .unwrap();
        let saved = app.load_oidc_settings().await.unwrap();
        assert_eq!(
            (saved.display_name.as_str(), saved.client_secret.as_str()),
            ("SSO", "top-secret")
        );

        update.client_secret = Some(String::new());
        let view = app.update_oidc_settings(&admin, update).await.unwrap();
        assert!(!view.client_secret_set);

        let outsider = User {
            id: "outsider".into(),
            username: "outsider".into(),
            password_hash: None,
            password_change_required: false,
            account_kind: Default::default(),
            authorization: scryer_domain::UserAuthorization {
                loaded: true,
                ..Default::default()
            },
        };
        assert!(app.get_oidc_settings(&outsider).await.is_err());
    }

    #[tokio::test]
    async fn redirect_uri_joins_the_base_path_once() {
        let Fixture { app, .. } = fixture(enabled_settings()).await;
        let addressing = InstanceAddressing {
            base_path: "/scryer".into(),
            ..Default::default()
        };
        for public_url in [
            "https://scryer.example",
            "https://scryer.example/scryer",
            "https://scryer.example/scryer/",
        ] {
            app.install_public_url(
                PublicUrlPolicy::new(None, Some(public_url)),
                addressing.clone(),
            );
            assert_eq!(
                app.oidc_redirect_uri().as_deref(),
                Some("https://scryer.example/scryer/auth/oidc/callback"),
                "{public_url}"
            );
        }
        app.install_public_url(PublicUrlPolicy::default(), addressing);
        assert_eq!(app.oidc_redirect_uri(), None);
        assert_eq!(app.oidc_login_option().await.unwrap(), None);
        assert_eq!(
            reason_of(app.begin_oidc_authorization(None).await),
            reason::PUBLIC_URL_REQUIRED
        );
    }

    #[tokio::test]
    async fn begin_builds_the_authorization_request() {
        let Fixture { app, client, .. } = fixture(enabled_settings()).await;
        assert_eq!(
            app.oidc_login_option().await.unwrap(),
            Some(OidcLoginOption {
                display_name: "Authentik".into()
            })
        );
        let start = app.begin_oidc_authorization(None).await.unwrap();
        let url = &start.authorization_url;
        assert!(url.starts_with("https://idp.example/authorize?tenant=main&"));
        let param = |name| query_param(url, name).unwrap();
        assert_eq!(param("response_type"), "code");
        assert_eq!(param("client_id"), "scryer");
        assert_eq!(
            param("redirect_uri"),
            "https://scryer.example/auth/oidc/callback"
        );
        assert_eq!(param("scope"), "openid profile email");
        assert_eq!(param("code_challenge_method"), "S256");
        assert_ne!(param("state"), param("nonce"));
        assert_eq!(start.browser_binding.len(), 43);

        client.answer("sub-1", Some("alice"), &[]);
        let result = app
            .complete_oidc_authorization(
                &param("state"),
                Some("the-code"),
                None,
                Some(&start.browser_binding),
            )
            .await;
        assert!(!result.link_flow);
        result.outcome.unwrap();
        let exchange = client.exchanges.lock().unwrap().pop().unwrap();
        assert_eq!(exchange.code, "the-code");
        assert_eq!(exchange.expected_nonce, param("nonce"));
        assert_eq!(
            crate::oauth::pkce_s256_challenge(&exchange.code_verifier),
            param("code_challenge")
        );
        assert_eq!(exchange.config.client_secret, "secret");

        let mut off = enabled_settings();
        off.enabled = false;
        app.upsert_system_setting_json(OIDC_SETTINGS_KEY, &off, None)
            .await
            .unwrap();
        assert_eq!(app.oidc_login_option().await.unwrap(), None);
        assert_eq!(
            reason_of(app.begin_oidc_authorization(None).await),
            reason::NOT_CONFIGURED
        );
    }

    #[tokio::test]
    async fn auto_created_users_get_admin_only_from_admin_groups() {
        let Fixture { app, client, .. } = fixture(enabled_settings()).await;

        client.answer("sub-admin", Some("boss"), &["scryer-admins"]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (boss, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(boss.username, "boss");
        assert_eq!(
            boss.account_kind,
            scryer_domain::UserAccountKind::ExternalAutoProvisioned
        );
        assert!(boss.password_hash.is_none());
        assert_eq!(
            app_mask(&app, &boss.id).await,
            scryer_domain::UserAuthorization::full_admin().app
        );

        client.answer("sub-member", Some("boss"), &["family"]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (member, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(member.username, "boss-2", "never reuses an existing user");
        assert_eq!(
            app_mask(&app, &member.id).await,
            scryer_domain::AppPermissionMask::NONE
        );

        client.answer("sub-reserved", Some("recovery-admin"), &[]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (reserved, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(reserved.username, "recovery-admin-2");

        client.answer("sub-email", None, &[]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (by_email, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(by_email.username, "sub-email");
    }

    #[tokio::test]
    async fn allowed_groups_refuse_other_accounts() {
        let mut settings = enabled_settings();
        settings.allowed_groups = vec!["family".into()];
        let Fixture { app, client, .. } = fixture(settings).await;
        client.answer("sub-1", Some("stranger"), &["other"]);
        assert_eq!(
            reason_of(sign_in_ticket(&app).await),
            reason::GROUP_NOT_ALLOWED
        );
        client.answer("sub-2", Some("cousin"), &["family"]);
        sign_in_ticket(&app).await.unwrap();
    }

    #[tokio::test]
    async fn unknown_accounts_are_refused_when_auto_create_is_off() {
        let mut settings = enabled_settings();
        settings.auto_create_users = false;
        let Fixture {
            app,
            client,
            identities,
            ..
        } = fixture(settings).await;
        client.answer("sub-1", Some("alice"), &["scryer-admins"]);
        assert_eq!(
            reason_of(sign_in_ticket(&app).await),
            reason::ACCOUNT_NOT_PROVISIONED
        );
        assert!(identities.rows.lock().unwrap().is_empty());
        assert!(
            app.services
                .identity
                .users
                .get_by_username("alice")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn returning_sign_in_syncs_admin_only_for_provisioned_users() {
        let Fixture {
            app,
            admin,
            client,
            identities,
        } = fixture(enabled_settings()).await;

        client.answer("sub-p", Some("provisioned"), &["scryer-admins"]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (provisioned, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(
            app_mask(&app, &provisioned.id).await,
            scryer_domain::UserAuthorization::full_admin().app
        );

        // Leaving the admin group demotes the user Scryer created.
        client.answer("sub-p", Some("renamed"), &[]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (again, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(again.id, provisioned.id);
        assert_eq!(
            app_mask(&app, &provisioned.id).await,
            scryer_domain::AppPermissionMask::NONE
        );
        let row = identities.rows.lock().unwrap()[0].clone();
        assert_eq!(row.username.as_deref(), Some("renamed"));
        assert!(row.last_login_at.is_some());

        // A linked existing user keeps the permissions Scryer gave it.
        let admin_mask = app_mask(&app, &admin.id).await;
        let link = app.create_oidc_link_intent(&admin).await.unwrap();
        let intent = link.strip_prefix("/auth/oidc/start?link=").unwrap();
        client.answer("sub-admin", Some("admin"), &[]);
        let linked = sign_in(&app, Some(intent)).await;
        assert!(linked.link_flow);
        assert_eq!(
            linked.outcome.unwrap(),
            OidcAuthorizationOutcome::Linked {
                user_id: admin.id.clone()
            }
        );
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (signed_in, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(signed_in.id, admin.id, "links never duplicate the user");
        assert_eq!(app_mask(&app, &admin.id).await, admin_mask);
        assert_eq!(app.list_oidc_identities(&admin).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn disabled_users_cannot_sign_in() {
        let Fixture { app, client, .. } = fixture(enabled_settings()).await;
        client.answer("sub-1", Some("alice"), &[]);
        let ticket = sign_in_ticket(&app).await.unwrap();
        let (alice, _) = app.redeem_oidc_login_ticket(&ticket).await.unwrap();

        let ticket = sign_in_ticket(&app).await.unwrap();
        app.services
            .identity
            .users
            .update_login_status_and_rotate_session(
                &alice.id,
                scryer_domain::UserLoginStatus::Disabled,
                "rotated",
            )
            .await
            .unwrap();
        assert_eq!(
            reason_of(app.redeem_oidc_login_ticket(&ticket).await),
            reason::ACCOUNT_DISABLED
        );
        assert_eq!(
            reason_of(sign_in_ticket(&app).await),
            reason::ACCOUNT_DISABLED
        );
    }

    #[tokio::test]
    async fn link_flow_refuses_conflicts_and_reused_intents() {
        let Fixture {
            app, admin, client, ..
        } = fixture(enabled_settings()).await;
        client.answer("sub-shared", Some("shared"), &[]);
        sign_in_ticket(&app).await.unwrap();

        let link = app.create_oidc_link_intent(&admin).await.unwrap();
        let intent = link.strip_prefix("/auth/oidc/start?link=").unwrap();
        let result = sign_in(&app, Some(intent)).await;
        assert!(result.link_flow);
        assert_eq!(reason_of(result.outcome), reason::IDENTITY_LINKED_ELSEWHERE);
        assert_eq!(
            reason_of(app.begin_oidc_authorization(Some(intent)).await),
            reason::LINK_INTENT_INVALID,
            "an intent is single use"
        );

        client.answer("sub-admin", Some("admin"), &[]);
        let link = app.create_oidc_link_intent(&admin).await.unwrap();
        let intent = link.strip_prefix("/auth/oidc/start?link=").unwrap();
        sign_in(&app, Some(intent)).await.outcome.unwrap();
        client.answer("sub-admin-2", Some("admin"), &[]);
        let link = app.create_oidc_link_intent(&admin).await.unwrap();
        let intent = link.strip_prefix("/auth/oidc/start?link=").unwrap();
        assert_eq!(
            reason_of(sign_in(&app, Some(intent)).await.outcome),
            reason::ALREADY_LINKED
        );

        let identity = app.list_oidc_identities(&admin).await.unwrap().remove(0);
        app.unlink_oidc_identity(&admin, &identity.id)
            .await
            .unwrap();
        assert_eq!(
            reason_of(app.unlink_oidc_identity(&admin, &identity.id).await),
            reason::IDENTITY_NOT_FOUND
        );
    }

    #[tokio::test]
    async fn states_and_tickets_are_single_use_and_bound_to_the_browser() {
        let Fixture { app, client, .. } = fixture(enabled_settings()).await;
        client.answer("sub-1", Some("alice"), &[]);

        let start = app.begin_oidc_authorization(None).await.unwrap();
        let state = query_param(&start.authorization_url, "state").unwrap();
        let wrong = app
            .complete_oidc_authorization(&state, Some("code"), None, Some("other-browser"))
            .await;
        assert_eq!(reason_of(wrong.outcome), reason::STATE_INVALID);
        let reused = app
            .complete_oidc_authorization(&state, Some("code"), None, Some(&start.browser_binding))
            .await;
        assert!(!reused.link_flow);
        assert_eq!(reason_of(reused.outcome), reason::STATE_INVALID);

        let start = app.begin_oidc_authorization(None).await.unwrap();
        let state = query_param(&start.authorization_url, "state").unwrap();
        let missing = app
            .complete_oidc_authorization(&state, None, None, None)
            .await;
        assert_eq!(reason_of(missing.outcome), reason::STATE_INVALID);

        let start = app.begin_oidc_authorization(None).await.unwrap();
        let state = query_param(&start.authorization_url, "state").unwrap();
        let denied = app
            .complete_oidc_authorization(
                &state,
                None,
                Some("access_denied"),
                Some(&start.browser_binding),
            )
            .await;
        assert_eq!(reason_of(denied.outcome), reason::PROVIDER_ERROR);
        assert!(client.exchanges.lock().unwrap().is_empty());

        let ticket = sign_in_ticket(&app).await.unwrap();
        app.redeem_oidc_login_ticket(&ticket).await.unwrap();
        assert_eq!(
            reason_of(app.redeem_oidc_login_ticket(&ticket).await),
            reason::TICKET_INVALID
        );
    }

    #[test]
    fn flow_maps_expire_entries_and_evict_the_oldest_when_full() {
        let start = Instant::now();
        let ttl = StdDuration::from_secs(60);
        let mut map = BoundedFlowMap::default();
        for n in 0..3u8 {
            map.insert([n; 32], n, start + StdDuration::from_secs(n.into()), ttl, 3);
        }
        map.insert([9; 32], 9, start + StdDuration::from_secs(5), ttl, 3);
        assert_eq!(map.len(), 3);
        assert_eq!(map.take(&[0; 32], start, ttl), None, "oldest evicted");
        assert_eq!(
            map.take(&[1; 32], start + StdDuration::from_secs(5), ttl),
            Some(1)
        );
        assert_eq!(
            map.take(&[1; 32], start + StdDuration::from_secs(5), ttl),
            None
        );
        assert_eq!(
            map.take(&[2; 32], start + StdDuration::from_secs(62), ttl),
            None,
            "expired entries are not returned"
        );
        map.insert([7; 32], 7, start + StdDuration::from_secs(70), ttl, 3);
        assert_eq!(map.len(), 1, "insert prunes expired entries");

        let store = OidcFlowStore::default();
        store.insert_ticket(
            "ticket",
            LoginTicket {
                user_id: "u".into(),
                auth_session_version: None,
            },
            start,
        );
        assert!(
            store
                .take_ticket("ticket", start + LOGIN_TICKET_TTL)
                .is_none()
        );
        store.insert_link_intent("intent", "u".into(), start);
        assert!(
            store
                .take_link_intent("intent", start + LINK_INTENT_TTL)
                .is_none()
        );
    }
}
