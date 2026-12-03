import assert from "node:assert/strict";
import test from "node:test";
import { createOAuthClientRegistrationMutation } from "./mutations.ts";

test("OAuth client creation aliases the schema field to the UI response key", () => {
  assert.match(
    createOAuthClientRegistrationMutation,
    /createOAuthClientRegistration: createOauthClientRegistration\(input: \$input\)/,
  );
});

test("OpenID Connect sign-in reads the same login payload as Plex sign-in", async () => {
  const { loginWithOidcMutation, loginWithPlexMutation } =
    await import("./mutations.ts");
  const payload = (document: string) =>
    document.slice(document.indexOf("{", document.indexOf("(input")));
  assert.match(loginWithOidcMutation, /loginWithOidc\(input: \$input\)/);
  assert.match(loginWithOidcMutation, /\$input: LoginWithOidcInput!/);
  assert.equal(payload(loginWithOidcMutation), payload(loginWithPlexMutation));
});

test("OpenID Connect discovery and linking read only what the UI shows", async () => {
  const { startOidcLinkMutation, testOidcDiscoveryMutation } =
    await import("./mutations.ts");
  assert.match(
    testOidcDiscoveryMutation,
    /testOidcDiscovery\(issuerUrl: \$issuerUrl\) \{\s*issuer\s*\}/,
  );
  assert.match(startOidcLinkMutation, /startOidcLink \{\s*startPath\s*\}/);
});
