import assert from "node:assert/strict";
import test from "node:test";

import type { OidcSettings } from "../types/settings.ts";
import {
  oidcDraftChanged,
  oidcDraftFromSettings,
  oidcSettingsInputFromDraft,
} from "./oidc-settings-draft.ts";

const SAVED: OidcSettings = {
  enabled: true,
  displayName: "Authentik",
  issuerUrl: "https://auth.example.com/application/o/scryer/",
  clientId: "scryer",
  clientSecretSet: true,
  scopes: ["groups"],
  groupsClaim: "groups",
  allowedGroups: ["Scryer Users", "family"],
  adminGroups: ["Scryer Admins"],
  autoCreateUsers: true,
  redirectUri: "https://media.example/auth/oidc/callback",
};

test("an untouched draft saves nothing and keeps the saved secret", () => {
  const draft = oidcDraftFromSettings(SAVED);
  assert.equal(draft.allowedGroups, "Scryer Users, family");
  assert.equal(oidcDraftChanged(SAVED, draft), false);
  const input = oidcSettingsInputFromDraft(draft);
  assert.equal("clientSecret" in input, false);
  assert.deepEqual(input.allowedGroups, ["Scryer Users", "family"]);
  assert.equal("redirectUri" in input, false);
  assert.equal("clientSecretSet" in input, false);
});

test("a typed secret is sent, and clearing sends an empty string", () => {
  const draft = oidcDraftFromSettings(SAVED);
  const typed = { ...draft, clientSecret: "s3cret " };
  assert.equal(oidcDraftChanged(SAVED, typed), true);
  assert.equal(oidcSettingsInputFromDraft(typed).clientSecret, "s3cret ");

  const cleared = { ...draft, clearClientSecret: true, clientSecret: "" };
  assert.equal(oidcDraftChanged(SAVED, cleared), true);
  assert.equal(oidcSettingsInputFromDraft(cleared).clientSecret, "");
});

test("list and text fields are normalized before comparing and saving", () => {
  const draft = {
    ...oidcDraftFromSettings(SAVED),
    displayName: "  Authentik ",
    allowedGroups: "Scryer Users,family,",
  };
  assert.equal(oidcDraftChanged(SAVED, draft), false);

  const changed = { ...draft, adminGroups: "Scryer Admins, Owners" };
  assert.equal(oidcDraftChanged(SAVED, changed), true);
  assert.deepEqual(oidcSettingsInputFromDraft(changed).adminGroups, [
    "Scryer Admins",
    "Owners",
  ]);
  assert.deepEqual(
    oidcSettingsInputFromDraft({ ...draft, scopes: "groups offline_access" })
      .scopes,
    ["groups", "offline_access"],
  );
});
