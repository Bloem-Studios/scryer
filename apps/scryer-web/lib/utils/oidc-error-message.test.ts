import assert from "node:assert/strict";
import test from "node:test";

import { userFacingGraphQlErrorMessage } from "../graphql/error-message.ts";
import { PUBLIC_ERROR_REASON_CODES } from "../graphql/public-error-reason-codes.ts";
import { loadLocaleDictionary, t } from "../i18n/index.ts";
import {
  OIDC_REFUSAL_CODES,
  OIDC_REFUSAL_KEYS,
  oidcReasonMessage,
} from "./oidc-error-message.ts";

// Mirrors `oidc::ALL` in crates/scryer-application/src/error_reasons.rs.
const SERVER_OIDC_REASONS = [
  "OIDC_NOT_CONFIGURED",
  "OIDC_SIGN_IN_UNAVAILABLE",
  "OIDC_PUBLIC_URL_REQUIRED",
  "OIDC_SETTINGS_INCOMPLETE",
  "OIDC_ISSUER_URL_INVALID",
  "OIDC_SETTINGS_INVALID",
  "OIDC_DISCOVERY_FAILED",
  "OIDC_STATE_INVALID",
  "OIDC_PROVIDER_ERROR",
  "OIDC_TOKEN_EXCHANGE_FAILED",
  "OIDC_ID_TOKEN_INVALID",
  "OIDC_GROUP_NOT_ALLOWED",
  "OIDC_ACCOUNT_NOT_PROVISIONED",
  "OIDC_ACCOUNT_DISABLED",
  "OIDC_TICKET_INVALID",
  "OIDC_IDENTITY_LINKED_ELSEWHERE",
  "OIDC_ALREADY_LINKED",
  "OIDC_LINK_INTENT_INVALID",
  "OIDC_USERNAME_UNAVAILABLE",
  "OIDC_IDENTITY_NOT_FOUND",
  "OIDC_LAST_SIGN_IN_METHOD",
  "OIDC_START_FAILED",
];

function coded(reason: string, code: string) {
  return {
    graphQLErrors: [
      {
        message: "This sentence was reworded",
        extensions: { code, reason },
      },
    ],
  };
}

test("every OpenID Connect reason the server defines has a key, a code and copy", () => {
  assert.deepEqual(
    Object.keys(OIDC_REFUSAL_KEYS).sort(),
    [...SERVER_OIDC_REASONS].sort(),
  );
  assert.deepEqual(
    Object.keys(OIDC_REFUSAL_CODES).sort(),
    [...SERVER_OIDC_REASONS].sort(),
  );
  for (const [reason, key] of Object.entries(OIDC_REFUSAL_KEYS)) {
    assert.notEqual(t(key, "eng"), key, `${reason} has no English copy`);
    assert.deepEqual(PUBLIC_ERROR_REASON_CODES.get(reason), [
      OIDC_REFUSAL_CODES[reason],
    ]);
  }
});

test("a coded OpenID Connect refusal is translated, not the server sentence", async () => {
  const lastMethod = coded("OIDC_LAST_SIGN_IN_METHOD", "VALIDATION_ERROR");
  assert.equal(
    userFacingGraphQlErrorMessage(lastMethod, "Failed"),
    t("error.reason.OIDC_LAST_SIGN_IN_METHOD", "eng"),
  );
  await loadLocaleDictionary("deu");
  const german = userFacingGraphQlErrorMessage(lastMethod, "Failed", (key) =>
    t(key, "deu"),
  );
  assert.notEqual(german, "This sentence was reworded");
  assert.notEqual(german, userFacingGraphQlErrorMessage(lastMethod, "Failed"));

  assert.equal(
    userFacingGraphQlErrorMessage(
      coded("OIDC_IDENTITY_NOT_FOUND", "NOT_FOUND"),
      "Failed",
    ),
    t("error.reason.OIDC_IDENTITY_NOT_FOUND", "eng"),
  );
});

test("a reason arriving with an unexpected code falls back to the server sentence", () => {
  assert.equal(
    userFacingGraphQlErrorMessage(
      coded("OIDC_GROUP_NOT_ALLOWED", "PLUGIN_FAILED"),
      "Failed",
    ),
    "This sentence was reworded",
  );
});

test("a redirect's oidc_error code is translated, and an unknown one gets the fallback", () => {
  const translate = (key: string) => t(key, "eng");
  assert.equal(
    oidcReasonMessage("OIDC_GROUP_NOT_ALLOWED", translate, "fallback"),
    t("error.reason.OIDC_GROUP_NOT_ALLOWED", "eng"),
  );
  assert.equal(
    oidcReasonMessage("OIDC_SOMETHING_NEW", translate, "fallback"),
    "fallback",
  );
  assert.equal(
    oidcReasonMessage("toString", translate, "fallback"),
    "fallback",
  );
  assert.equal(oidcReasonMessage(null, translate, "fallback"), "fallback");
});
