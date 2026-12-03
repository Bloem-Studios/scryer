/**
 * Conditions OpenID Connect sign-in, account linking and its settings report.
 * Each arrives either as `extensions.reason` on a GraphQL error or as the
 * `oidc_error` query parameter the server's callback redirects with, and each
 * is said in the viewer's language. A GraphQL reason this client does not know
 * shows the server's sentence; an unknown query-parameter code has no sentence
 * to show, so it gets the generic failure copy.
 */
export const OIDC_REFUSAL_KEYS: Readonly<Record<string, string>> = {
  OIDC_NOT_CONFIGURED: "error.reason.OIDC_NOT_CONFIGURED",
  OIDC_SIGN_IN_UNAVAILABLE: "error.reason.OIDC_SIGN_IN_UNAVAILABLE",
  OIDC_PUBLIC_URL_REQUIRED: "error.reason.OIDC_PUBLIC_URL_REQUIRED",
  OIDC_SETTINGS_INCOMPLETE: "error.reason.OIDC_SETTINGS_INCOMPLETE",
  OIDC_ISSUER_URL_INVALID: "error.reason.OIDC_ISSUER_URL_INVALID",
  OIDC_SETTINGS_INVALID: "error.reason.OIDC_SETTINGS_INVALID",
  OIDC_DISCOVERY_FAILED: "error.reason.OIDC_DISCOVERY_FAILED",
  OIDC_STATE_INVALID: "error.reason.OIDC_STATE_INVALID",
  OIDC_PROVIDER_ERROR: "error.reason.OIDC_PROVIDER_ERROR",
  OIDC_TOKEN_EXCHANGE_FAILED: "error.reason.OIDC_TOKEN_EXCHANGE_FAILED",
  OIDC_ID_TOKEN_INVALID: "error.reason.OIDC_ID_TOKEN_INVALID",
  OIDC_GROUP_NOT_ALLOWED: "error.reason.OIDC_GROUP_NOT_ALLOWED",
  OIDC_ACCOUNT_NOT_PROVISIONED: "error.reason.OIDC_ACCOUNT_NOT_PROVISIONED",
  OIDC_ACCOUNT_DISABLED: "error.reason.OIDC_ACCOUNT_DISABLED",
  OIDC_TICKET_INVALID: "error.reason.OIDC_TICKET_INVALID",
  OIDC_IDENTITY_LINKED_ELSEWHERE: "error.reason.OIDC_IDENTITY_LINKED_ELSEWHERE",
  OIDC_ALREADY_LINKED: "error.reason.OIDC_ALREADY_LINKED",
  OIDC_LINK_INTENT_INVALID: "error.reason.OIDC_LINK_INTENT_INVALID",
  OIDC_USERNAME_UNAVAILABLE: "error.reason.OIDC_USERNAME_UNAVAILABLE",
  OIDC_IDENTITY_NOT_FOUND: "error.reason.OIDC_IDENTITY_NOT_FOUND",
  OIDC_LAST_SIGN_IN_METHOD: "error.reason.OIDC_LAST_SIGN_IN_METHOD",
  OIDC_START_FAILED: "error.reason.OIDC_START_FAILED",
};

/**
 * The GraphQL error code each OpenID Connect reason arrives with. The server
 * raises them as validation refusals, except a missing linked identity, which
 * is a not-found.
 */
export const OIDC_REFUSAL_CODES: Readonly<Record<string, string>> = {
  ...Object.fromEntries(
    Object.keys(OIDC_REFUSAL_KEYS).map((reason) => [
      reason,
      "VALIDATION_ERROR",
    ]),
  ),
  OIDC_IDENTITY_NOT_FOUND: "NOT_FOUND",
};

type Translate = (
  key: string,
  values?: Record<string, string | number | boolean | null | undefined>,
) => string;

/**
 * The message for an `oidc_error` code from a redirect: its translation when
 * this client knows the code, otherwise `fallback`. The code is never shown.
 */
export function oidcReasonMessage(
  reason: string | null | undefined,
  t: Translate,
  fallback: string,
): string {
  if (reason && Object.hasOwn(OIDC_REFUSAL_KEYS, reason)) {
    return t(OIDC_REFUSAL_KEYS[reason]);
  }
  return fallback;
}
