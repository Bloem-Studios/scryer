/**
 * Browser-side pieces of OpenID Connect sign-in and account linking.
 *
 * Sign-in is a full-page round trip: the login page sends the browser to the
 * server's start route, the provider authenticates the user, and the server
 * redirects back to `<base>/login#oidc_ticket=<ticket>` (or
 * `<base>/login?oidc_error=<REASON>`). The ticket is redeemed once with the
 * `loginWithOidc` mutation. The redirect target and the "keep me signed in"
 * choice cannot ride along through the provider, so they wait in
 * sessionStorage for the return.
 */

/** sessionStorage key for what the login page needs after the round trip. */
export const OIDC_LOGIN_STATE_STORAGE_KEY = "scryer.oidcLogin";

/** The server route that begins sign-in, relative to the instance base path. */
export const OIDC_START_PATH = "/auth/oidc/start";

/** Query parameter carrying a reason code after a failed round trip. */
export const OIDC_ERROR_PARAM = "oidc_error";

/** Query parameter the profile page gets after a successful account link. */
export const OIDC_LINK_RESULT_PARAM = "oidc";

const OIDC_TICKET_HASH_KEY = "oidc_ticket";
const REASON_CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;

export type OidcLoginState = {
  redirect: string;
  persistSession: boolean;
};

function hashParams(hash: string): URLSearchParams {
  return new URLSearchParams(hash.startsWith("#") ? hash.slice(1) : hash);
}

/** The sign-in ticket in a URL fragment such as `#oidc_ticket=abc`, if any. */
export function readOidcTicketFromHash(hash: string): string | null {
  const ticket = hashParams(hash).get(OIDC_TICKET_HASH_KEY)?.trim();
  return ticket ? ticket : null;
}

/**
 * The fragment with the ticket removed, as `#…` or an empty string, so the
 * ticket never stays in the address bar or the history entry.
 */
export function hashWithoutOidcTicket(hash: string): string {
  const params = hashParams(hash);
  if (!params.has(OIDC_TICKET_HASH_KEY)) {
    return hash === "#" ? "" : hash;
  }
  params.delete(OIDC_TICKET_HASH_KEY);
  const rest = params.toString();
  return rest ? `#${rest}` : "";
}

/**
 * A reason code from the `oidc_error` parameter. Anything that is not shaped
 * like a code is dropped rather than shown.
 */
export function readOidcErrorCode(search: URLSearchParams): string | null {
  const value = search.get(OIDC_ERROR_PARAM)?.trim() ?? "";
  return REASON_CODE_PATTERN.test(value) ? value : null;
}

export function serializeOidcLoginState(state: OidcLoginState): string {
  return JSON.stringify(state);
}

/**
 * The saved state, or null when it is missing or malformed. The redirect is
 * kept only when it is a same-origin path; anything else becomes `/`.
 */
export function parseOidcLoginState(
  raw: string | null | undefined,
): OidcLoginState | null {
  if (!raw) return null;
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const { redirect, persistSession } = value as Record<string, unknown>;
  return {
    redirect:
      typeof redirect === "string" &&
      redirect.startsWith("/") &&
      !redirect.startsWith("//")
        ? redirect
        : "/",
    persistSession: persistSession === true,
  };
}

/**
 * The absolute URL to navigate to for a server start path such as
 * `/auth/oidc/start?link=…`, or null when the path is not an app-relative
 * path. `toBackendUrl` turns an app-relative path (without a query) into the
 * backend URL under the instance base path.
 */
export function resolveOidcStartUrl(
  startPath: string,
  toBackendUrl: (path: string) => string,
): string | null {
  const trimmed = startPath.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.includes("\\")
  ) {
    return null;
  }
  const queryIndex = trimmed.indexOf("?");
  const path = queryIndex === -1 ? trimmed : trimmed.slice(0, queryIndex);
  const query = queryIndex === -1 ? "" : trimmed.slice(queryIndex);
  const hashIndex = query.indexOf("#");
  const search = hashIndex === -1 ? query : query.slice(0, hashIndex);
  return `${toBackendUrl(path)}${search === "?" ? "" : search}`;
}

function uniqueNonEmpty(values: string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of values) {
    const value = raw.trim();
    if (value && !seen.has(value)) {
      seen.add(value);
      result.push(value);
    }
  }
  return result;
}

/** Scopes typed as one line, separated by spaces or commas. */
export function parseOidcScopes(value: string): string[] {
  return uniqueNonEmpty(value.split(/[\s,]+/));
}

/**
 * Group names typed as one value, separated by commas or new lines. Spaces
 * stay inside a name, since provider group names often have them.
 */
export function parseOidcGroups(value: string): string[] {
  return uniqueNonEmpty(value.split(/[,\n\r]+/));
}

/** The host of an issuer URL for display, or the issuer itself when it is not a URL. */
export function oidcIssuerHost(issuer: string): string {
  try {
    return new URL(issuer).host || issuer;
  } catch {
    return issuer;
  }
}
