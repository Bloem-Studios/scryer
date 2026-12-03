//! Browser routes for OpenID Connect single sign-on.
//!
//! `GET /auth/oidc/start` begins a sign-in (or, with `?link=<intent>`, an
//! account link) and sends the browser to the provider. The provider returns to
//! `GET /auth/oidc/callback`. Both answer with a redirect, never a page: a
//! finished sign-in lands on `<base>/login#oidc_ticket=<ticket>`, which the login
//! page redeems with the `loginWithOidc` mutation; a finished link lands on
//! `<base>/settings/profile?oidc=linked`; a failure lands on the login or profile
//! page with `?oidc_error=<REASON>`. The ticket travels in the fragment so it
//! never reaches a server log or a `Referer` header.

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use scryer_application::error_reasons::oidc as oidc_reason;
use scryer_application::{
    AppError, AppUseCase, OIDC_BROWSER_BINDING_COOKIE, OIDC_CALLBACK_PATH, OIDC_START_PATH,
    OidcAuthorizationOutcome,
};
use scryer_interface::context::AuthRuntimeStateHandle;

use crate::base_path::BasePath;

/// How long the browser-binding cookie lives, in seconds. Matches the lifetime
/// of a pending authorization; a slower sign-in simply starts over.
const BINDING_COOKIE_MAX_AGE_SECONDS: u32 = 600;
/// Cookie path below the base path, so the binding is sent only to these routes.
const OIDC_COOKIE_PATH: &str = "/auth/oidc";
const LOGIN_PAGE: &str = "/login";
const PROFILE_PAGE: &str = "/settings/profile";

#[derive(Clone)]
pub(crate) struct OidcRouteState {
    pub(crate) app: AppUseCase,
    pub(crate) base_path: BasePath,
    pub(crate) auth_runtime: AuthRuntimeStateHandle,
    /// Whether Scryer itself terminates TLS (`SCRYER_TLS_CERT`/`SCRYER_TLS_KEY`).
    pub(crate) tls: bool,
}

pub(crate) fn oidc_router(state: OidcRouteState) -> Router {
    Router::new()
        .route(OIDC_START_PATH, get(oidc_start))
        .route(OIDC_CALLBACK_PATH, get(oidc_callback))
        .with_state(state)
}

async fn oidc_start(
    State(state): State<OidcRouteState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let link = query_param(query.as_deref(), "link");
    let link_flow = link.is_some();
    if !state.auth_runtime.snapshot().effective_form_login_enabled {
        return redirect(
            &error_location(
                &state.base_path,
                link_flow,
                oidc_reason::SIGN_IN_UNAVAILABLE,
            ),
            None,
        );
    }
    let start = match state.app.begin_oidc_authorization(link.as_deref()).await {
        Ok(start) => start,
        Err(error) => {
            let reason = oidc_error_reason(&error, oidc_reason::START_FAILED);
            tracing::debug!(reason, link_flow, "OpenID Connect sign-in did not start");
            return redirect(&error_location(&state.base_path, link_flow, reason), None);
        }
    };
    let secure = cookie_secure(&state, &headers);
    let cookie = binding_cookie(&state.base_path, &start.browser_binding, secure);
    match (
        HeaderValue::from_str(&start.authorization_url),
        HeaderValue::from_str(&cookie),
    ) {
        (Ok(location), Ok(cookie)) => redirect_to(location, Some(cookie)),
        _ => {
            tracing::warn!("OpenID Connect authorization URL or binding is not a valid header");
            redirect(
                &error_location(&state.base_path, link_flow, oidc_reason::START_FAILED),
                None,
            )
        }
    }
}

async fn oidc_callback(
    State(state): State<OidcRouteState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let clear = clear_binding_cookie(&state.base_path, cookie_secure(&state, &headers));
    if !state.auth_runtime.snapshot().effective_form_login_enabled {
        return redirect(
            &error_location(&state.base_path, false, oidc_reason::SIGN_IN_UNAVAILABLE),
            Some(clear),
        );
    }
    let query = query.as_deref();
    let Some(pending_state) = query_param(query, "state").filter(|value| !value.is_empty()) else {
        return redirect(
            &error_location(&state.base_path, false, oidc_reason::STATE_INVALID),
            Some(clear),
        );
    };
    let code = query_param(query, "code");
    let provider_error = query_param(query, "error");
    let binding = cookie_value(&headers, OIDC_BROWSER_BINDING_COOKIE);
    let result = state
        .app
        .complete_oidc_authorization(
            &pending_state,
            code.as_deref(),
            provider_error.as_deref(),
            binding.as_deref(),
        )
        .await;
    let location = match result.outcome {
        Ok(OidcAuthorizationOutcome::LoginTicket(ticket)) => {
            ticket_location(&state.base_path, &ticket)
        }
        Ok(OidcAuthorizationOutcome::Linked { .. }) => linked_location(&state.base_path),
        Err(error) => {
            let reason = oidc_error_reason(&error, oidc_reason::PROVIDER_ERROR);
            tracing::debug!(
                reason,
                link_flow = result.link_flow,
                "OpenID Connect sign-in did not finish"
            );
            error_location(&state.base_path, result.link_flow, reason)
        }
    };
    redirect(&location, Some(clear))
}

/// The OIDC reason an error names, or `fallback` when it names none of them.
/// Only this area's codes reach the browser; the pages translate exactly these.
fn oidc_error_reason(error: &AppError, fallback: &'static str) -> &'static str {
    error
        .reason()
        .filter(|reason| oidc_reason::ALL.contains(reason))
        .unwrap_or(fallback)
}

fn error_location(base_path: &BasePath, link_flow: bool, reason: &str) -> String {
    let page = if link_flow { PROFILE_PAGE } else { LOGIN_PAGE };
    format!(
        "{}?oidc_error={}",
        base_path.join(page),
        form_encode(reason)
    )
}

fn ticket_location(base_path: &BasePath, ticket: &str) -> String {
    format!(
        "{}#oidc_ticket={}",
        base_path.join(LOGIN_PAGE),
        form_encode(ticket)
    )
}

fn linked_location(base_path: &BasePath) -> String {
    format!("{}?oidc=linked", base_path.join(PROFILE_PAGE))
}

fn form_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Whether the browser reaches Scryer over HTTPS: Scryer terminates TLS, a
/// proxy says so, or the public URL is https.
fn cookie_secure(state: &OidcRouteState, headers: &HeaderMap) -> bool {
    state.tls
        || crate::middleware::request_is_secure(headers)
        || state
            .app
            .public_url_runtime()
            .snapshot()
            .url()
            .is_some_and(|url| url.scheme() == "https")
}

fn binding_cookie(base_path: &BasePath, binding: &str, secure: bool) -> String {
    cookie(base_path, binding, BINDING_COOKIE_MAX_AGE_SECONDS, secure)
}

fn clear_binding_cookie(base_path: &BasePath, secure: bool) -> HeaderValue {
    HeaderValue::from_str(&cookie(base_path, "", 0, secure))
        .unwrap_or_else(|_| HeaderValue::from_static("scryer_oidc_binding=; Max-Age=0"))
}

fn cookie(base_path: &BasePath, value: &str, max_age: u32, secure: bool) -> String {
    let mut cookie = format!(
        "{OIDC_BROWSER_BINDING_COOKIE}={value}; HttpOnly; SameSite=Lax; Path={}; Max-Age={max_age}",
        base_path.join(OIDC_COOKIE_PATH)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// The first value of `name` in a query string. Unknown parameters (a provider
/// may add `iss` or `session_state`) and repeats are ignored.
fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn redirect(location: &str, cookie: Option<HeaderValue>) -> Response {
    match HeaderValue::from_str(location) {
        Ok(location) => redirect_to(location, cookie),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn redirect_to(location: HeaderValue, cookie: Option<HeaderValue>) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, location);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(cookie) = cookie {
        headers.append(header::SET_COOKIE, cookie);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base_path::mount_router;
    use crate::middleware::integration_test_common as common;

    use axum::body::Body;
    use axum::http::Request;
    use scryer_interface::context::AuthRuntimeStateSnapshot;
    use tower::ServiceExt as _;

    fn snapshot(form_login_enabled: bool) -> AuthRuntimeStateSnapshot {
        AuthRuntimeStateSnapshot {
            form_login_enabled,
            skip_login_for_local_ips: false,
            effective_form_login_enabled: form_login_enabled,
            webauthn_configured: false,
            passkey_enabled: false,
            env_override_active: false,
            env_override_description: None,
            epoch: 1,
        }
    }

    async fn router(base_path: &str, form_login_enabled: bool) -> Router {
        let context = common::TestContext::new().await;
        let base_path = BasePath::from_raw(Some(base_path));
        let router = oidc_router(OidcRouteState {
            app: context.app.clone(),
            base_path: base_path.clone(),
            auth_runtime: AuthRuntimeStateHandle::new(snapshot(form_login_enabled)),
            tls: false,
        });
        mount_router(router, &base_path)
    }

    async fn get(router: Router, uri: &str) -> Response {
        router
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    fn header<'a>(response: &'a Response, name: header::HeaderName) -> &'a str {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn start_redirects_to_login_when_form_login_is_off() {
        let response = get(router("/", false).await, "/auth/oidc/start").await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            header(&response, header::LOCATION),
            "/login?oidc_error=OIDC_SIGN_IN_UNAVAILABLE"
        );
        assert_eq!(header(&response, header::CACHE_CONTROL), "no-store");
        assert_eq!(header(&response, header::REFERRER_POLICY), "no-referrer");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }

    #[tokio::test]
    async fn start_under_a_base_path_returns_a_link_to_the_profile_page() {
        let response = get(
            router("/scryer", false).await,
            "/scryer/auth/oidc/start?link=intent",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            header(&response, header::LOCATION),
            "/scryer/settings/profile?oidc_error=OIDC_SIGN_IN_UNAVAILABLE"
        );
    }

    #[tokio::test]
    async fn callback_clears_the_binding_when_form_login_is_off() {
        let response = get(
            router("/scryer", false).await,
            "/scryer/auth/oidc/callback?state=s&code=c",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            header(&response, header::LOCATION),
            "/scryer/login?oidc_error=OIDC_SIGN_IN_UNAVAILABLE"
        );
        let cookie = header(&response, header::SET_COOKIE);
        assert!(cookie.starts_with("scryer_oidc_binding=;"), "{cookie}");
        assert!(cookie.contains("Max-Age=0"), "{cookie}");
        assert!(cookie.contains("Path=/scryer/auth/oidc"), "{cookie}");
    }

    #[tokio::test]
    async fn callback_without_state_is_refused_before_the_application() {
        let response = get(
            router("/", true).await,
            "/auth/oidc/callback?code=c&iss=https%3A%2F%2Fidp",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            header(&response, header::LOCATION),
            "/login?oidc_error=OIDC_STATE_INVALID"
        );
        assert!(header(&response, header::SET_COOKIE).contains("Max-Age=0"));
        assert_eq!(header(&response, header::REFERRER_POLICY), "no-referrer");
    }

    #[test]
    fn binding_cookie_is_scoped_to_the_oidc_routes() {
        let root = BasePath::from_raw(None);
        let prefixed = BasePath::from_raw(Some("/scryer/"));

        assert_eq!(
            binding_cookie(&root, "abc", false),
            "scryer_oidc_binding=abc; HttpOnly; SameSite=Lax; Path=/auth/oidc; Max-Age=600"
        );
        assert_eq!(
            binding_cookie(&prefixed, "abc", true),
            "scryer_oidc_binding=abc; HttpOnly; SameSite=Lax; Path=/scryer/auth/oidc; Max-Age=600; Secure"
        );
        assert_eq!(
            clear_binding_cookie(&prefixed, true).to_str().unwrap(),
            "scryer_oidc_binding=; HttpOnly; SameSite=Lax; Path=/scryer/auth/oidc; Max-Age=0; Secure"
        );
    }

    #[test]
    fn redirect_targets_follow_the_base_path() {
        let root = BasePath::from_raw(None);
        let prefixed = BasePath::from_raw(Some("/media"));

        assert_eq!(
            error_location(&root, false, oidc_reason::GROUP_NOT_ALLOWED),
            "/login?oidc_error=OIDC_GROUP_NOT_ALLOWED"
        );
        assert_eq!(
            error_location(&prefixed, true, oidc_reason::ALREADY_LINKED),
            "/media/settings/profile?oidc_error=OIDC_ALREADY_LINKED"
        );
        assert_eq!(
            ticket_location(&prefixed, "t-1_2"),
            "/media/login#oidc_ticket=t-1_2"
        );
        assert_eq!(
            ticket_location(&root, "a+b/c="),
            "/login#oidc_ticket=a%2Bb%2Fc%3D"
        );
        assert_eq!(
            linked_location(&prefixed),
            "/media/settings/profile?oidc=linked"
        );
    }

    #[test]
    fn only_oidc_reasons_reach_the_browser() {
        let coded = AppError::validation_refused(oidc_reason::TICKET_INVALID, "expired");
        assert_eq!(
            oidc_error_reason(&coded, oidc_reason::PROVIDER_ERROR),
            "OIDC_TICKET_INVALID"
        );
        let uncoded = AppError::Validation("something".into());
        assert_eq!(
            oidc_error_reason(&uncoded, oidc_reason::PROVIDER_ERROR),
            "OIDC_PROVIDER_ERROR"
        );
        let other_area = AppError::unauthorized_reason("SOME_OTHER_REASON", "no");
        assert_eq!(
            oidc_error_reason(&other_area, oidc_reason::START_FAILED),
            "OIDC_START_FAILED"
        );
    }

    #[test]
    fn cookie_and_query_values_are_read_exactly() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("other=1; scryer_oidc_binding_x=no"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("scryer_oidc_binding=yes"),
        );
        assert_eq!(
            cookie_value(&headers, OIDC_BROWSER_BINDING_COOKIE).as_deref(),
            Some("yes")
        );
        assert_eq!(cookie_value(&HeaderMap::new(), "x"), None);

        let query = Some("state=a%2Bb&code=c&state=second&session_state=z");
        assert_eq!(query_param(query, "state").as_deref(), Some("a+b"));
        assert_eq!(query_param(query, "code").as_deref(), Some("c"));
        assert_eq!(query_param(query, "error"), None);
        assert_eq!(query_param(None, "state"), None);
    }
}
