import assert from "node:assert/strict";
import test from "node:test";

import {
  hashWithoutOidcTicket,
  oidcIssuerHost,
  parseOidcGroups,
  parseOidcLoginState,
  parseOidcScopes,
  readOidcErrorCode,
  readOidcTicketFromHash,
  resolveOidcStartUrl,
  serializeOidcLoginState,
} from "./oidc-login.ts";

test("the sign-in ticket is read from the fragment the server redirects to", () => {
  assert.equal(
    readOidcTicketFromHash("#oidc_ticket=abc.DEF-123"),
    "abc.DEF-123",
  );
  assert.equal(readOidcTicketFromHash("oidc_ticket=abc"), "abc");
  assert.equal(readOidcTicketFromHash("#section=2&oidc_ticket=a%2Bb"), "a+b");
  assert.equal(readOidcTicketFromHash(""), null);
  assert.equal(readOidcTicketFromHash("#oidc_ticket="), null);
  assert.equal(readOidcTicketFromHash("#other=1"), null);
});

test("stripping the ticket keeps any other fragment and drops an empty one", () => {
  assert.equal(hashWithoutOidcTicket("#oidc_ticket=abc"), "");
  assert.equal(
    hashWithoutOidcTicket("#section=2&oidc_ticket=abc"),
    "#section=2",
  );
  assert.equal(hashWithoutOidcTicket("#section"), "#section");
  assert.equal(hashWithoutOidcTicket("#"), "");
  assert.equal(hashWithoutOidcTicket(""), "");
});

test("only reason-shaped oidc_error values are kept", () => {
  const read = (search: string) =>
    readOidcErrorCode(new URLSearchParams(search));
  assert.equal(
    read("?oidc_error=OIDC_GROUP_NOT_ALLOWED"),
    "OIDC_GROUP_NOT_ALLOWED",
  );
  assert.equal(
    read("?redirect=%2F&oidc_error=OIDC_STATE_INVALID"),
    "OIDC_STATE_INVALID",
  );
  assert.equal(read("?oidc_error=<script>"), null);
  assert.equal(read("?oidc_error=Some sentence"), null);
  assert.equal(read("?oidc_error="), null);
  assert.equal(read(""), null);
});

test("saved login state round-trips and keeps only same-origin redirects", () => {
  const saved = serializeOidcLoginState({
    redirect: "/movies?view=grid",
    persistSession: true,
  });
  assert.deepEqual(parseOidcLoginState(saved), {
    redirect: "/movies?view=grid",
    persistSession: true,
  });
  assert.deepEqual(
    parseOidcLoginState(
      JSON.stringify({ redirect: "//evil.example", persistSession: "yes" }),
    ),
    { redirect: "/", persistSession: false },
  );
  assert.deepEqual(
    parseOidcLoginState(JSON.stringify({ redirect: "https://evil.example" })),
    { redirect: "/", persistSession: false },
  );
  assert.equal(parseOidcLoginState(null), null);
  assert.equal(parseOidcLoginState("not json"), null);
  assert.equal(parseOidcLoginState("[1]"), null);
});

test("a start path is resolved under the backend base path with its query", () => {
  const backend = (path: string) => `https://media.example/scryer${path}`;
  assert.equal(
    resolveOidcStartUrl("/auth/oidc/start", backend),
    "https://media.example/scryer/auth/oidc/start",
  );
  assert.equal(
    resolveOidcStartUrl("/auth/oidc/start?link=abc%2Bdef", backend),
    "https://media.example/scryer/auth/oidc/start?link=abc%2Bdef",
  );
  assert.equal(
    resolveOidcStartUrl("/auth/oidc/start?link=x#frag", backend),
    "https://media.example/scryer/auth/oidc/start?link=x",
  );
  assert.equal(resolveOidcStartUrl("//evil.example/x", backend), null);
  assert.equal(resolveOidcStartUrl("https://evil.example/x", backend), null);
  assert.equal(resolveOidcStartUrl("/\\evil.example", backend), null);
  assert.equal(resolveOidcStartUrl("auth/oidc/start", backend), null);
});

test("scopes split on spaces and commas; groups keep inner spaces", () => {
  assert.deepEqual(
    parseOidcScopes(" groups, offline_access  profile,,groups "),
    ["groups", "offline_access", "profile"],
  );
  assert.deepEqual(parseOidcScopes("   "), []);
  assert.deepEqual(
    parseOidcGroups("Scryer Admins, media-users\nFamily ,Scryer Admins,"),
    ["Scryer Admins", "media-users", "Family"],
  );
  assert.deepEqual(parseOidcGroups(""), []);
});

test("the issuer is shown by its host", () => {
  assert.equal(
    oidcIssuerHost("https://auth.example.com/application/o/scryer/"),
    "auth.example.com",
  );
  assert.equal(
    oidcIssuerHost("https://auth.example.com:8443"),
    "auth.example.com:8443",
  );
  assert.equal(oidcIssuerHost("not a url"), "not a url");
});
