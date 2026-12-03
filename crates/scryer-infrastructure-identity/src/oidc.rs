//! OpenID Connect protocol client: discovery, authorization-code exchange and
//! ID-token validation against the provider's JWKS.
//!
//! Discovery documents and signing keys are cached per issuer for a bounded
//! time in a bounded map. Failures are never cached. Secrets (the client
//! secret, the authorization code, the PKCE verifier and every token) are never
//! logged or placed in an error.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use scryer_application::error_reasons::oidc as reasons;
use scryer_application::{
    AppError, AppResult, OidcClient, OidcCodeExchange, OidcProviderMetadata, VerifiedOidcClaims,
};
use scryer_outbound_http::{BoundedBodyError, no_redirect_reqwest_client, read_body_bounded};
use serde::Deserialize;
use serde_json::{Map, Value};

/// How long a successful discovery (and the signing keys fetched with it) is reused.
const DISCOVERY_TTL: Duration = Duration::from_secs(15 * 60);
/// Issuers kept in the cache at once. Scryer has one configured provider; the
/// headroom covers an administrator testing other issuers.
const MAX_CACHED_PROVIDERS: usize = 8;
/// Minimum time between signing-key refetches caused by an unknown key.
const JWKS_FORCED_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
/// Deadline for each request to the provider.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
const MAX_JWKS_BYTES: usize = 256 * 1024;
/// ID tokens can carry long group lists, so the token response gets more room.
const MAX_TOKEN_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_ERROR_BYTES: usize = 16 * 1024;
const MAX_JWKS_KEYS: usize = 64;
/// Allowed clock skew for `exp`, `nbf` and `iat`, in seconds.
const CLOCK_LEEWAY_SECS: u64 = 60;
/// OpenID Connect Core §2: `sub` must not exceed 255 ASCII characters.
const MAX_SUBJECT_LEN: usize = 255;

/// Asymmetric signature algorithms an ID token may use. `none` cannot be
/// represented by [`Algorithm`] and HMAC is deliberately absent: an HMAC key
/// would be the client secret, and a JWKS must never supply one.
const ALLOWED_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

pub struct HttpOidcClient {
    client: reqwest::Client,
    providers: Mutex<HashMap<String, CachedProvider>>,
}

#[derive(Clone)]
struct CachedProvider {
    metadata: OidcProviderMetadata,
    token_auth: TokenAuthMethod,
    fetched_at: Instant,
    jwks: Option<Arc<Vec<Jwk>>>,
    last_forced_jwks_refresh: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
}

#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<Value>,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    #[serde(default)]
    error: Option<String>,
}

/// Why a request to the provider failed, for logs only.
#[derive(Clone, Copy)]
enum FetchFailure {
    Timeout,
    Connect,
    Transport,
    Status(u16),
    TooLarge,
    Read,
}

impl FetchFailure {
    fn kind(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Transport => "transport",
            Self::Status(_) => "status",
            Self::TooLarge => "too_large",
            Self::Read => "read",
        }
    }

    fn status(self) -> Option<u16> {
        match self {
            Self::Status(status) => Some(status),
            _ => None,
        }
    }
}

impl HttpOidcClient {
    pub fn new() -> Self {
        Self {
            client: no_redirect_reqwest_client(),
            providers: Mutex::new(HashMap::new()),
        }
    }

    /// Cached discovery for `issuer_url`, fetched when absent or stale.
    async fn provider(&self, issuer_url: &str) -> AppResult<CachedProvider> {
        let configured = issuer_url.trim();
        let key = issuer_key(configured).to_string();
        if let Some(cached) = self.cached_provider(&key) {
            return Ok(cached);
        }
        let (metadata, token_auth) = self.fetch_discovery(configured).await?;
        let entry = CachedProvider {
            metadata,
            token_auth,
            fetched_at: Instant::now(),
            jwks: None,
            last_forced_jwks_refresh: None,
        };
        self.insert_provider(key, entry.clone());
        Ok(entry)
    }

    fn cached_provider(&self, key: &str) -> Option<CachedProvider> {
        let providers = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        providers
            .get(key)
            .filter(|entry| entry.fetched_at.elapsed() < DISCOVERY_TTL)
            .cloned()
    }

    fn insert_provider(&self, key: String, entry: CachedProvider) {
        let mut providers = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        if !providers.contains_key(&key) && providers.len() >= MAX_CACHED_PROVIDERS {
            providers.retain(|_, cached| cached.fetched_at.elapsed() < DISCOVERY_TTL);
            if providers.len() >= MAX_CACHED_PROVIDERS
                && let Some(oldest) = providers
                    .iter()
                    .min_by_key(|(_, cached)| cached.fetched_at)
                    .map(|(issuer, _)| issuer.clone())
            {
                providers.remove(&oldest);
            }
        }
        providers.insert(key, entry);
    }

    /// Stores signing keys on the cache entry they were fetched for, unless the
    /// entry has since been replaced by a newer discovery.
    fn store_jwks(&self, key: &str, discovered_at: Instant, keys: Arc<Vec<Jwk>>) {
        let mut providers = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = providers.get_mut(key)
            && entry.fetched_at == discovered_at
        {
            entry.jwks = Some(keys);
        }
    }

    /// Claims the right to refetch the signing keys because of an unknown key.
    /// At most one such refetch per issuer per [`JWKS_FORCED_REFRESH_INTERVAL`].
    fn try_begin_forced_refresh(&self, key: &str) -> bool {
        let mut providers = self.providers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = providers.get_mut(key) else {
            return false;
        };
        if entry
            .last_forced_jwks_refresh
            .is_some_and(|at| at.elapsed() < JWKS_FORCED_REFRESH_INTERVAL)
        {
            return false;
        }
        entry.last_forced_jwks_refresh = Some(Instant::now());
        true
    }

    async fn fetch_discovery(
        &self,
        configured_issuer: &str,
    ) -> AppResult<(OidcProviderMetadata, TokenAuthMethod)> {
        if !is_http_url(configured_issuer) {
            return Err(discovery_failed(
                configured_issuer,
                "invalid_issuer_url",
                "The issuer URL is not a valid http(s) URL.",
            ));
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer_key(configured_issuer)
        );
        let body = self
            .get_bounded(&url, MAX_DISCOVERY_BYTES)
            .await
            .map_err(|failure| {
                tracing::warn!(
                                   issuer = %configured_issuer,
                                   failure = failure.kind(),
                status = ?failure.status(),
                                   "OIDC discovery request failed"
                               );
                AppError::validation_refused(
                    reasons::DISCOVERY_FAILED,
                    "The provider's discovery document could not be read.",
                )
            })?;
        let document: DiscoveryDocument = serde_json::from_slice(&body).map_err(|_| {
            discovery_failed(
                configured_issuer,
                "malformed_document",
                "The provider's discovery document is not valid.",
            )
        })?;
        if issuer_key(&document.issuer) != issuer_key(configured_issuer) {
            return Err(discovery_failed(
                configured_issuer,
                "issuer_mismatch",
                "The provider's discovery document names a different issuer.",
            ));
        }
        for endpoint in [
            &document.authorization_endpoint,
            &document.token_endpoint,
            &document.jwks_uri,
        ] {
            if !is_http_url(endpoint) {
                return Err(discovery_failed(
                    configured_issuer,
                    "invalid_endpoint",
                    "The provider's discovery document lists an invalid endpoint.",
                ));
            }
        }
        let token_auth = select_token_auth(document.token_endpoint_auth_methods_supported);
        Ok((
            OidcProviderMetadata {
                issuer: document.issuer,
                authorization_endpoint: document.authorization_endpoint,
                token_endpoint: document.token_endpoint,
                jwks_uri: document.jwks_uri,
            },
            token_auth,
        ))
    }

    async fn fetch_jwks(&self, metadata: &OidcProviderMetadata) -> AppResult<Arc<Vec<Jwk>>> {
        let body = self
            .get_bounded(&metadata.jwks_uri, MAX_JWKS_BYTES)
            .await
            .map_err(|failure| {
                tracing::warn!(
                                   issuer = %metadata.issuer,
                                   failure = failure.kind(),
                status = ?failure.status(),
                                   "OIDC signing key request failed"
                               );
                AppError::validation_refused(
                    reasons::DISCOVERY_FAILED,
                    "The provider's signing keys could not be read.",
                )
            })?;
        let raw: RawJwks = serde_json::from_slice(&body).map_err(|_| {
            discovery_failed(
                &metadata.issuer,
                "malformed_jwks",
                "The provider's signing keys are not valid.",
            )
        })?;
        // A key Scryer cannot parse is skipped rather than failing the whole set.
        let keys = raw
            .keys
            .into_iter()
            .take(MAX_JWKS_KEYS)
            .filter_map(|value| serde_json::from_value::<Jwk>(value).ok())
            .collect();
        Ok(Arc::new(keys))
    }

    async fn get_bounded(&self, url: &str, limit: usize) -> Result<Vec<u8>, FetchFailure> {
        let response = self
            .client
            .get(url)
            .timeout(REQUEST_TIMEOUT)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(classify_transport)?;
        if !response.status().is_success() {
            return Err(FetchFailure::Status(response.status().as_u16()));
        }
        read_body_bounded(response, limit)
            .await
            .map_err(classify_body)
    }

    async fn request_id_token(
        &self,
        provider: &CachedProvider,
        exchange: &OidcCodeExchange,
    ) -> AppResult<String> {
        let config = &exchange.config;
        let issuer = provider.metadata.issuer.as_str();
        let use_basic = !config.client_secret.is_empty()
            && provider.token_auth == TokenAuthMethod::ClientSecretBasic;
        // Built before any await: the serializer itself is not `Send`.
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", &exchange.code)
                .append_pair("redirect_uri", &exchange.redirect_uri)
                .append_pair("code_verifier", &exchange.code_verifier)
                .append_pair("client_id", &config.client_id);
            if !config.client_secret.is_empty() && !use_basic {
                form.append_pair("client_secret", &config.client_secret);
            }
            form.finish()
        };

        let mut request = self
            .client
            .post(&provider.metadata.token_endpoint)
            .timeout(REQUEST_TIMEOUT)
            .header(reqwest::header::ACCEPT, "application/json");
        if use_basic {
            // RFC 6749 §2.3.1: the id and secret are form-urlencoded before they
            // are joined and base64-encoded.
            request = request.basic_auth(
                form_urlencode(&config.client_id),
                Some(form_urlencode(&config.client_secret)),
            );
        }
        let response = request
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .send()
            .await
            .map_err(|error| token_exchange_failed(issuer, classify_transport(error), None))?;

        let status = response.status();
        if !status.is_success() {
            let provider_error = read_body_bounded(response, MAX_TOKEN_ERROR_BYTES)
                .await
                .ok()
                .and_then(|body| serde_json::from_slice::<TokenErrorResponse>(&body).ok())
                .and_then(|parsed| parsed.error)
                .filter(|code| is_oauth_error_code(code));
            return Err(token_exchange_failed(
                issuer,
                FetchFailure::Status(status.as_u16()),
                provider_error.as_deref(),
            ));
        }
        let body = read_body_bounded(response, MAX_TOKEN_RESPONSE_BYTES)
            .await
            .map_err(|error| token_exchange_failed(issuer, classify_body(error), None))?;
        let parsed: TokenResponse = serde_json::from_slice(&body).map_err(|_| {
            tracing::warn!(
                issuer = %issuer,
                failure = "malformed_response",
                "OIDC token exchange failed"
            );
            AppError::validation_refused(
                reasons::TOKEN_EXCHANGE_FAILED,
                "The provider's token response is not valid.",
            )
        })?;
        match parsed.id_token {
            Some(id_token) if !id_token.is_empty() => Ok(id_token),
            _ => {
                tracing::warn!(
                    issuer = %issuer,
                    failure = "missing_id_token",
                    "OIDC token exchange failed"
                );
                Err(AppError::validation_refused(
                    reasons::TOKEN_EXCHANGE_FAILED,
                    "The provider did not return an ID token.",
                ))
            }
        }
    }

    async fn validate_id_token(
        &self,
        cache_key: &str,
        provider: &CachedProvider,
        id_token: &str,
        exchange: &OidcCodeExchange,
    ) -> AppResult<VerifiedOidcClaims> {
        let issuer = provider.metadata.issuer.as_str();
        let header = jsonwebtoken::decode_header(id_token).map_err(|_| {
            id_token_invalid(issuer, "malformed_header", "The ID token is malformed.")
        })?;
        if !ALLOWED_ALGORITHMS.contains(&header.alg) {
            return Err(id_token_invalid(
                issuer,
                "algorithm_not_allowed",
                "The ID token uses a signature algorithm Scryer does not accept.",
            ));
        }
        let kid = header.kid.as_deref();

        let mut keys = match &provider.jwks {
            Some(keys) => keys.clone(),
            None => {
                let keys = self.fetch_jwks(&provider.metadata).await?;
                self.store_jwks(cache_key, provider.fetched_at, keys.clone());
                keys
            }
        };
        if select_keys(&keys, kid, header.alg).is_empty()
            && self.try_begin_forced_refresh(cache_key)
        {
            tracing::debug!(issuer = %issuer, "OIDC signing key not found; refetching keys");
            keys = self.fetch_jwks(&provider.metadata).await?;
            self.store_jwks(cache_key, provider.fetched_at, keys.clone());
        }
        let candidates = select_keys(&keys, kid, header.alg);
        if candidates.is_empty() {
            return Err(id_token_invalid(
                issuer,
                "unknown_signing_key",
                "The ID token is signed with a key the provider does not publish.",
            ));
        }

        let mut validation = Validation::new(header.alg);
        validation.leeway = CLOCK_LEEWAY_SECS;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = true;
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[exchange.config.client_id.as_str()]);

        let mut last_failure = (
            "unusable_signing_key",
            "The provider's signing key cannot be used.",
        );
        let mut claims = None;
        for jwk in candidates {
            let Ok(key) = DecodingKey::from_jwk(jwk) else {
                continue;
            };
            match jsonwebtoken::decode::<Map<String, Value>>(id_token, &key, &validation) {
                Ok(data) => {
                    claims = Some(data.claims);
                    break;
                }
                Err(error) => last_failure = classify_jwt_error(error.kind()),
            }
        }
        let Some(claims) = claims else {
            let (failure, message) = last_failure;
            return Err(id_token_invalid(issuer, failure, message));
        };

        check_claims(issuer, &claims, exchange)
    }
}

impl Default for HttpOidcClient {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl OidcClient for HttpOidcClient {
    async fn discover(&self, issuer_url: &str) -> AppResult<OidcProviderMetadata> {
        Ok(self.provider(issuer_url).await?.metadata)
    }

    async fn exchange_code(&self, exchange: OidcCodeExchange) -> AppResult<VerifiedOidcClaims> {
        let cache_key = issuer_key(exchange.config.issuer_url.trim()).to_string();
        let provider = self.provider(&exchange.config.issuer_url).await?;
        let id_token = self.request_id_token(&provider, &exchange).await?;
        self.validate_id_token(&cache_key, &provider, &id_token, &exchange)
            .await
    }
}

/// The issuer with one trailing slash removed, used for comparison and as the cache key.
fn issuer_key(issuer: &str) -> &str {
    issuer.strip_suffix('/').unwrap_or(issuer)
}

fn is_http_url(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some_and(|host| !host.is_empty())
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// client_secret_basic unless the provider lists client_secret_post and not basic.
fn select_token_auth(supported: Option<Vec<String>>) -> TokenAuthMethod {
    match supported {
        Some(methods)
            if methods.iter().any(|m| m == "client_secret_post")
                && !methods.iter().any(|m| m == "client_secret_basic") =>
        {
            TokenAuthMethod::ClientSecretPost
        }
        _ => TokenAuthMethod::ClientSecretBasic,
    }
}

fn form_urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// An OAuth `error` code is a short token (RFC 6749 §5.2); anything else is not logged.
fn is_oauth_error_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Signing keys that may verify a token with this `kid` and algorithm.
fn select_keys<'a>(keys: &'a [Jwk], kid: Option<&str>, alg: Algorithm) -> Vec<&'a Jwk> {
    keys.iter()
        .filter(|jwk| match kid {
            Some(kid) => jwk.common.key_id.as_deref() == Some(kid),
            None => true,
        })
        .filter(|jwk| key_matches_algorithm(jwk, alg))
        .collect()
}

fn key_matches_algorithm(jwk: &Jwk, alg: Algorithm) -> bool {
    match &jwk.common.public_key_use {
        None | Some(PublicKeyUse::Signature) => {}
        Some(_) => return false,
    }
    if let Some(key_alg) = jwk.common.key_algorithm
        && Algorithm::from_str(&key_alg.to_string()).ok() != Some(alg)
    {
        return false;
    }
    match (&jwk.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(params), Algorithm::ES256) => {
            params.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::EllipticCurve(params), Algorithm::ES384) => {
            params.curve == EllipticCurve::P384
        }
        (AlgorithmParameters::OctetKeyPair(params), Algorithm::EdDSA) => {
            params.curve == EllipticCurve::Ed25519
        }
        // Symmetric ("oct") and unknown key types are never accepted.
        _ => false,
    }
}

/// A log label and a sentence for a jsonwebtoken failure, from its typed kind.
fn classify_jwt_error(kind: &jsonwebtoken::errors::ErrorKind) -> (&'static str, &'static str) {
    use jsonwebtoken::errors::ErrorKind;
    const GENERIC: &str = "The ID token's signature or claims are not valid.";
    match kind {
        ErrorKind::ExpiredSignature => ("expired", "The ID token has expired."),
        ErrorKind::ImmatureSignature => ("not_yet_valid", "The ID token is not valid yet."),
        ErrorKind::InvalidIssuer => (
            "wrong_issuer",
            "The ID token was issued by a different provider.",
        ),
        ErrorKind::InvalidAudience => (
            "wrong_audience",
            "The ID token was issued to a different client.",
        ),
        ErrorKind::InvalidSignature => ("bad_signature", GENERIC),
        ErrorKind::InvalidAlgorithm => ("algorithm_not_allowed", GENERIC),
        ErrorKind::MissingRequiredClaim(_) => ("missing_claim", GENERIC),
        ErrorKind::InvalidClaimFormat(_) => ("malformed_claim", GENERIC),
        _ => ("invalid_token", GENERIC),
    }
}

/// The OIDC checks jsonwebtoken does not make, then claim extraction.
fn check_claims(
    issuer: &str,
    claims: &Map<String, Value>,
    exchange: &OidcCodeExchange,
) -> AppResult<VerifiedOidcClaims> {
    let client_id = exchange.config.client_id.as_str();

    // jsonwebtoken accepts an `iss` array that contains the issuer; OIDC requires one string.
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(id_token_invalid(
            issuer,
            "wrong_issuer",
            "The ID token was issued by a different provider.",
        ));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| aud.as_str() == Some(client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err(id_token_invalid(
            issuer,
            "wrong_audience",
            "The ID token was issued to a different client.",
        ));
    }
    match claims.get("azp") {
        None | Some(Value::Null) => {}
        Some(Value::String(azp)) if azp == client_id => {}
        Some(_) => {
            return Err(id_token_invalid(
                issuer,
                "wrong_authorized_party",
                "The ID token was issued to a different client.",
            ));
        }
    }
    let now = chrono::Utc::now().timestamp() as f64;
    match claims.get("iat").and_then(Value::as_f64) {
        Some(iat) if iat <= now + CLOCK_LEEWAY_SECS as f64 => {}
        Some(_) => {
            return Err(id_token_invalid(
                issuer,
                "issued_in_future",
                "The ID token's issue time is in the future.",
            ));
        }
        None => {
            return Err(id_token_invalid(
                issuer,
                "missing_iat",
                "The ID token has no issue time.",
            ));
        }
    }
    let nonce_ok = !exchange.expected_nonce.is_empty()
        && claims.get("nonce").and_then(Value::as_str) == Some(exchange.expected_nonce.as_str());
    if !nonce_ok {
        return Err(id_token_invalid(
            issuer,
            "nonce_mismatch",
            "The ID token does not belong to this sign-in request.",
        ));
    }
    let subject = match claims.get("sub").and_then(Value::as_str) {
        Some(sub) if !sub.is_empty() && sub.len() <= MAX_SUBJECT_LEN => sub.to_string(),
        _ => {
            return Err(id_token_invalid(
                issuer,
                "invalid_subject",
                "The ID token does not identify the account.",
            ));
        }
    };

    Ok(VerifiedOidcClaims {
        issuer: issuer.to_string(),
        subject,
        preferred_username: string_claim(claims, "preferred_username"),
        email: string_claim(claims, "email"),
        email_verified: match claims.get("email_verified") {
            Some(Value::Bool(verified)) => Some(*verified),
            // Some providers send the boolean as a string.
            Some(Value::String(text)) if text.eq_ignore_ascii_case("true") => Some(true),
            Some(Value::String(text)) if text.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        },
        name: string_claim(claims, "name"),
        groups: groups_claim(claims, &exchange.config.groups_claim),
    })
}

fn string_claim(claims: &Map<String, Value>, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// The configured groups claim as a list: an array of strings or a single
/// string. An absent claim, or one of another type, yields no groups.
fn groups_claim(claims: &Map<String, Value>, claim: &str) -> Vec<String> {
    if claim.is_empty() {
        return Vec::new();
    }
    match claims.get(claim) {
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .filter(|group| !group.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(group)) if !group.is_empty() => vec![group.clone()],
        _ => Vec::new(),
    }
}

fn classify_transport(error: reqwest::Error) -> FetchFailure {
    if error.is_timeout() {
        FetchFailure::Timeout
    } else if error.is_connect() {
        FetchFailure::Connect
    } else {
        FetchFailure::Transport
    }
}

fn classify_body(error: BoundedBodyError) -> FetchFailure {
    match error {
        BoundedBodyError::TooLarge { .. } => FetchFailure::TooLarge,
        _ => FetchFailure::Read,
    }
}

fn discovery_failed(issuer: &str, failure: &'static str, message: &'static str) -> AppError {
    tracing::warn!(issuer = %issuer, failure, "OIDC discovery failed");
    AppError::validation_refused(reasons::DISCOVERY_FAILED, message)
}

fn token_exchange_failed(
    issuer: &str,
    failure: FetchFailure,
    provider_error: Option<&str>,
) -> AppError {
    tracing::warn!(
           issuer = %issuer,
           failure = failure.kind(),
    status = ?failure.status(),
           provider_error = provider_error.unwrap_or(""),
           "OIDC token exchange failed"
       );
    AppError::validation_refused(
        reasons::TOKEN_EXCHANGE_FAILED,
        "The provider did not accept the sign-in code.",
    )
}

fn id_token_invalid(issuer: &str, failure: &'static str, message: &'static str) -> AppError {
    tracing::warn!(issuer = %issuer, failure, "OIDC ID token rejected");
    AppError::validation_refused(reasons::ID_TOKEN_INVALID, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use jsonwebtoken::{EncodingKey, Header};
    use scryer_application::OidcClientConfig;
    use serde_json::json;
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const CLIENT_ID: &str = "scryer-client";
    const CLIENT_SECRET: &str = "p@ss:w/rd +&";
    /// base64("scryer-client:p%40ss%3Aw%2Frd+%2B%26"), RFC 6749 §2.3.1.
    const EXPECTED_BASIC: &str = "Basic c2NyeWVyLWNsaWVudDpwJTQwc3MlM0F3JTJGcmQrJTJCJTI2";
    const NONCE: &str = "nonce-123";
    const DISCOVERY_PATH: &str = "/application/o/scryer/.well-known/openid-configuration";
    const JWKS_PATH: &str = "/application/o/scryer/jwks/";
    const TOKEN_PATH: &str = "/application/o/token/";

    struct SigningKey {
        kid: String,
        key: EncodingKey,
        jwk: Jwk,
    }

    fn es256_key(kid: &str) -> SigningKey {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("generate P-256 key");
        let key = EncodingKey::from_ec_der(pkcs8.as_ref());
        let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).expect("JWK from key");
        jwk.common.key_id = Some(kid.to_string());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        SigningKey {
            kid: kid.to_string(),
            key,
            jwk,
        }
    }

    /// Authentik signs ID tokens with RS256 by default.
    fn rs256_key(kid: &str) -> SigningKey {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::signature::KeyPair as _;
        use base64::Engine as _;
        let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
            .expect("generate RSA key");
        let pkcs8: Pkcs8V1Der<'static> = pair.as_der().expect("PKCS#8 DER");
        let key = EncodingKey::from_rsa_der(pkcs1_from_pkcs8(pkcs8.as_ref()));
        let public = aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(pair.public_key());
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwk: Jwk = serde_json::from_value(json!({
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": b64.encode(&public.n),
            "e": b64.encode(&public.e),
        }))
        .expect("RSA JWK");
        SigningKey {
            kid: kid.to_string(),
            key,
            jwk,
        }
    }

    /// The `RSAPrivateKey` (PKCS#1) inside a PKCS#8 `PrivateKeyInfo`, which is
    /// what jsonwebtoken's RSA signer reads.
    fn pkcs1_from_pkcs8(der: &[u8]) -> &[u8] {
        fn tlv(input: &[u8]) -> (u8, &[u8], &[u8]) {
            let tag = input[0];
            let (len, header) = match input[1] {
                short if short < 0x80 => (short as usize, 2),
                long => {
                    let count = (long & 0x7f) as usize;
                    let len = input[2..2 + count]
                        .iter()
                        .fold(0usize, |acc, byte| (acc << 8) | *byte as usize);
                    (len, 2 + count)
                }
            };
            (tag, &input[header..header + len], &input[header + len..])
        }
        let (tag, info, _) = tlv(der);
        assert_eq!(tag, 0x30, "PrivateKeyInfo is a SEQUENCE");
        let (_, _, rest) = tlv(info); // version
        let (_, _, rest) = tlv(rest); // algorithm
        let (tag, private_key, _) = tlv(rest);
        assert_eq!(tag, 0x04, "privateKey is an OCTET STRING");
        private_key
    }

    fn jwks_body(keys: &[&SigningKey]) -> Value {
        json!({ "keys": keys.iter().map(|k| k.jwk.clone()).collect::<Vec<_>>() })
    }

    fn issuer(server: &MockServer) -> String {
        format!("{}/application/o/scryer/", server.uri())
    }

    fn discovery_body(server: &MockServer, issuer: &str, auth_methods: Option<Value>) -> Value {
        let mut document = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{}/application/o/authorize/", server.uri()),
            "token_endpoint": format!("{}{TOKEN_PATH}", server.uri()),
            "jwks_uri": format!("{}{JWKS_PATH}", server.uri()),
        });
        if let Some(methods) = auth_methods {
            document["token_endpoint_auth_methods_supported"] = methods;
        }
        document
    }

    async fn mount_discovery(server: &MockServer) {
        let body = discovery_body(server, &issuer(server), None);
        Mock::given(method("GET"))
            .and(path(DISCOVERY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn mount_jwks(server: &MockServer, keys: &[&SigningKey]) {
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body(keys)))
            .mount(server)
            .await;
    }

    async fn mount_token(server: &MockServer, id_token: &str) {
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "access",
                "token_type": "Bearer",
                "id_token": id_token,
            })))
            .mount(server)
            .await;
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn base_claims(server: &MockServer) -> Value {
        json!({
            "iss": issuer(server),
            "sub": "subject-1",
            "aud": CLIENT_ID,
            "azp": CLIENT_ID,
            "exp": now() + 300,
            "iat": now(),
            "nonce": NONCE,
            "preferred_username": "alice",
            "email": "alice@example.test",
            "email_verified": true,
            "name": "Alice Example",
            "groups": ["scryer-admins", "media"],
        })
    }

    fn sign(key: &SigningKey, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(key.kid.clone());
        jsonwebtoken::encode(&header, claims, &key.key).expect("sign ID token")
    }

    fn exchange(server: &MockServer) -> OidcCodeExchange {
        OidcCodeExchange {
            config: OidcClientConfig {
                issuer_url: issuer(server),
                client_id: CLIENT_ID.to_string(),
                client_secret: CLIENT_SECRET.to_string(),
                groups_claim: "groups".to_string(),
            },
            code: "auth-code".to_string(),
            redirect_uri: "https://scryer.example.test/auth/oidc/callback".to_string(),
            code_verifier: "verifier-abc".to_string(),
            expected_nonce: NONCE.to_string(),
        }
    }

    /// A provider whose token endpoint returns `claims` signed with a fresh key.
    async fn provider_returning(claims: impl FnOnce(&MockServer) -> Value) -> MockServer {
        let server = MockServer::start().await;
        let key = es256_key("key-1");
        mount_discovery(&server).await;
        mount_jwks(&server, &[&key]).await;
        let token = sign(&key, &claims(&server));
        mount_token(&server, &token).await;
        server
    }

    fn reason(result: AppResult<impl std::fmt::Debug>) -> &'static str {
        result
            .expect_err("call should be refused")
            .validation_reason()
            .expect("refusal carries a reason")
    }

    fn requests_to(requests: &[Request], wanted: &str) -> usize {
        requests.iter().filter(|r| r.url.path() == wanted).count()
    }

    #[tokio::test]
    async fn oidc_exchange_accepts_rs256_id_tokens() {
        let server = MockServer::start().await;
        let key = rs256_key("rsa-1");
        mount_discovery(&server).await;
        mount_jwks(&server, &[&key]).await;
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(key.kid.clone());
        let token = jsonwebtoken::encode(&header, &base_claims(&server), &key.key)
            .expect("sign RS256 ID token");
        mount_token(&server, &token).await;

        let claims = HttpOidcClient::new()
            .exchange_code(exchange(&server))
            .await
            .expect("RS256 token accepted");
        assert_eq!(claims.subject, "subject-1");
        assert_eq!(claims.groups, vec!["scryer-admins", "media"]);
    }

    #[tokio::test]
    async fn oidc_exchange_returns_claims_and_groups() {
        let server = MockServer::start().await;
        let key = es256_key("key-1");
        Mock::given(method("GET"))
            .and(path(DISCOVERY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(discovery_body(
                &server,
                &issuer(&server),
                None,
            )))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body(&[&key])))
            .expect(1)
            .mount(&server)
            .await;
        let token = sign(&key, &base_claims(&server));
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .and(header("authorization", EXPECTED_BASIC))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(body_string_contains("grant_type=authorization_code"))
            .and(body_string_contains("code=auth-code"))
            .and(body_string_contains("code_verifier=verifier-abc"))
            .and(body_string_contains("client_id=scryer-client"))
            .and(body_string_contains(
                "redirect_uri=https%3A%2F%2Fscryer.example.test%2Fauth%2Foidc%2Fcallback",
            ))
            .and(|request: &Request| {
                !String::from_utf8_lossy(&request.body).contains("client_secret")
            })
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id_token": token })))
            .expect(2)
            .mount(&server)
            .await;

        let client = HttpOidcClient::new();
        let claims = client
            .exchange_code(exchange(&server))
            .await
            .expect("exchange succeeds");
        assert_eq!(
            claims,
            VerifiedOidcClaims {
                issuer: issuer(&server),
                subject: "subject-1".to_string(),
                preferred_username: Some("alice".to_string()),
                email: Some("alice@example.test".to_string()),
                email_verified: Some(true),
                name: Some("Alice Example".to_string()),
                groups: vec!["scryer-admins".to_string(), "media".to_string()],
            }
        );

        // A second sign-in reuses the cached discovery document and keys.
        client
            .exchange_code(exchange(&server))
            .await
            .expect("second exchange succeeds");
        let metadata = client.discover(&issuer(&server)).await.expect("discover");
        assert_eq!(metadata.issuer, issuer(&server));
        assert_eq!(
            metadata.token_endpoint,
            format!("{}{TOKEN_PATH}", server.uri())
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn oidc_uses_client_secret_post_when_basic_is_not_offered() {
        let server = MockServer::start().await;
        let key = es256_key("key-1");
        let body = discovery_body(
            &server,
            &issuer(&server),
            Some(json!(["client_secret_post", "private_key_jwt"])),
        );
        Mock::given(method("GET"))
            .and(path(DISCOVERY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        mount_jwks(&server, &[&key]).await;
        let token = sign(&key, &base_claims(&server));
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .and(body_string_contains("client_secret=p%40ss%3Aw%2Frd+%2B%26"))
            .and(body_string_contains("client_id=scryer-client"))
            .and(|request: &Request| !request.headers.contains_key("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id_token": token })))
            .expect(1)
            .mount(&server)
            .await;

        let claims = HttpOidcClient::new()
            .exchange_code(exchange(&server))
            .await
            .expect("exchange succeeds");
        assert_eq!(claims.subject, "subject-1");
        server.verify().await;
    }

    #[tokio::test]
    async fn oidc_groups_claim_accepts_single_string_and_absence() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["roles"] = json!("scryer-admins");
            claims
        })
        .await;
        let client = HttpOidcClient::new();

        let mut request = exchange(&server);
        request.config.groups_claim = "roles".to_string();
        let claims = client.exchange_code(request).await.expect("exchange");
        assert_eq!(claims.groups, vec!["scryer-admins".to_string()]);

        let mut request = exchange(&server);
        request.config.groups_claim = "missing".to_string();
        let claims = client.exchange_code(request).await.expect("exchange");
        assert!(claims.groups.is_empty());
    }

    #[tokio::test]
    async fn oidc_discovery_rejects_a_different_issuer() {
        let server = MockServer::start().await;
        let body = discovery_body(
            &server,
            "https://evil.example.test/application/o/scryer/",
            None,
        );
        Mock::given(method("GET"))
            .and(path(DISCOVERY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;

        let result = HttpOidcClient::new().discover(&issuer(&server)).await;
        assert_eq!(reason(result), reasons::DISCOVERY_FAILED);
    }

    #[tokio::test]
    async fn oidc_discovery_accepts_issuer_without_trailing_slash() {
        let server = MockServer::start().await;
        mount_discovery(&server).await;
        let configured = issuer(&server);
        let configured = configured.trim_end_matches('/');

        let metadata = HttpOidcClient::new()
            .discover(configured)
            .await
            .expect("discover");
        assert_eq!(metadata.issuer, issuer(&server));
    }

    #[tokio::test]
    async fn oidc_discovery_failure_is_not_cached() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DISCOVERY_PATH))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mount_discovery(&server).await;
        let client = HttpOidcClient::new();

        let first = client.discover(&issuer(&server)).await;
        assert_eq!(reason(first), reasons::DISCOVERY_FAILED);
        client
            .discover(&issuer(&server))
            .await
            .expect("retry after a failure fetches again");
    }

    #[tokio::test]
    async fn oidc_rejects_wrong_audience() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["aud"] = json!(["another-client"]);
            claims.as_object_mut().expect("object").remove("azp");
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_accepts_audience_array_containing_client() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["aud"] = json!(["another-client", CLIENT_ID]);
            claims
        })
        .await;
        HttpOidcClient::new()
            .exchange_code(exchange(&server))
            .await
            .expect("aud array containing the client is accepted");
    }

    #[tokio::test]
    async fn oidc_rejects_authorized_party_mismatch() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["aud"] = json!([CLIENT_ID, "another-client"]);
            claims["azp"] = json!("another-client");
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_token_issuer_mismatch() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["iss"] = json!(format!("{}/application/o/other/", server.uri()));
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_bad_or_missing_nonce() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["nonce"] = json!("other-nonce");
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);

        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims.as_object_mut().expect("object").remove("nonce");
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_expired_token() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["iat"] = json!(now() - 1200);
            claims["exp"] = json!(now() - 600);
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_token_issued_in_the_future() {
        let server = provider_returning(|server| {
            let mut claims = base_claims(server);
            claims["iat"] = json!(now() + 3600);
            claims["exp"] = json!(now() + 7200);
            claims
        })
        .await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_alg_none_and_hmac_tokens() {
        let server = MockServer::start().await;
        let key = es256_key("key-1");
        mount_discovery(&server).await;
        mount_jwks(&server, &[&key]).await;
        let claims = base_claims(&server);

        // alg "none" with an empty signature.
        let encode = |bytes: &[u8]| -> String {
            // Unpadded base64url without a base64 dependency.
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
                for i in 0..=chunk.len() {
                    out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
                }
            }
            out
        };
        let none_token = format!(
            "{}.{}.",
            encode(br#"{"alg":"none","kid":"key-1"}"#),
            encode(claims.to_string().as_bytes())
        );
        mount_token(&server, &none_token).await;
        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);

        // HS256 keyed with the client secret, the classic algorithm-confusion attack.
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("key-1".to_string());
        let hmac_key = EncodingKey::from_secret(CLIENT_SECRET.as_bytes()).expect("HMAC key");
        let hmac_server = MockServer::start().await;
        mount_discovery(&hmac_server).await;
        mount_jwks(&hmac_server, &[&key]).await;
        let hmac_token =
            jsonwebtoken::encode(&header, &base_claims(&hmac_server), &hmac_key).expect("sign");
        mount_token(&hmac_server, &hmac_token).await;
        let result = HttpOidcClient::new()
            .exchange_code(exchange(&hmac_server))
            .await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_rejects_signature_from_another_key_with_the_same_kid() {
        let server = MockServer::start().await;
        let published = es256_key("key-1");
        let attacker = es256_key("key-1");
        mount_discovery(&server).await;
        mount_jwks(&server, &[&published]).await;
        mount_token(&server, &sign(&attacker, &base_claims(&server))).await;

        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
    }

    #[tokio::test]
    async fn oidc_unknown_kid_refetches_keys_once_and_rate_limits() {
        let server = MockServer::start().await;
        let old_key = es256_key("old");
        let new_key = es256_key("new");
        mount_discovery(&server).await;
        // The first key fetch predates the rotation; later fetches include the new key.
        Mock::given(method("GET"))
            .and(path(JWKS_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body(&[&old_key])))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mount_jwks(&server, &[&old_key, &new_key]).await;
        let client = HttpOidcClient::new();

        // Prime the cache with the old key set.
        mount_token(&server, &sign(&old_key, &base_claims(&server))).await;
        client
            .exchange_code(exchange(&server))
            .await
            .expect("old key verifies");
        let requests = server.received_requests().await.expect("recording");
        assert_eq!(requests_to(&requests, JWKS_PATH), 1);

        // A token from the rotated key triggers exactly one refetch.
        server.reset().await;
        mount_discovery(&server).await;
        mount_jwks(&server, &[&old_key, &new_key]).await;
        mount_token(&server, &sign(&new_key, &base_claims(&server))).await;
        client
            .exchange_code(exchange(&server))
            .await
            .expect("rotated key verifies after one refetch");
        let requests = server.received_requests().await.expect("recording");
        assert_eq!(requests_to(&requests, JWKS_PATH), 1);
        assert_eq!(requests_to(&requests, DISCOVERY_PATH), 0);

        // Another unknown key right away is refused without a further fetch.
        server.reset().await;
        mount_discovery(&server).await;
        mount_jwks(&server, &[&old_key, &new_key]).await;
        let stranger = es256_key("stranger");
        mount_token(&server, &sign(&stranger, &base_claims(&server))).await;
        let result = client.exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::ID_TOKEN_INVALID);
        let requests = server.received_requests().await.expect("recording");
        assert_eq!(requests_to(&requests, JWKS_PATH), 0);
    }

    #[tokio::test]
    async fn oidc_token_endpoint_error_is_refused() {
        let server = MockServer::start().await;
        let key = es256_key("key-1");
        mount_discovery(&server).await;
        mount_jwks(&server, &[&key]).await;
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": "invalid_grant",
                "error_description": "The code has expired.",
            })))
            .mount(&server)
            .await;

        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::TOKEN_EXCHANGE_FAILED);
    }

    #[tokio::test]
    async fn oidc_token_response_without_id_token_is_refused() {
        let server = MockServer::start().await;
        mount_discovery(&server).await;
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "access_token": "a", "token_type": "Bearer" })),
            )
            .mount(&server)
            .await;

        let result = HttpOidcClient::new().exchange_code(exchange(&server)).await;
        assert_eq!(reason(result), reasons::TOKEN_EXCHANGE_FAILED);
    }

    #[test]
    fn oidc_token_auth_defaults_to_basic() {
        assert_eq!(select_token_auth(None), TokenAuthMethod::ClientSecretBasic);
        assert_eq!(
            select_token_auth(Some(vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string()
            ])),
            TokenAuthMethod::ClientSecretBasic
        );
        assert_eq!(
            select_token_auth(Some(vec!["client_secret_post".to_string()])),
            TokenAuthMethod::ClientSecretPost
        );
    }
}
