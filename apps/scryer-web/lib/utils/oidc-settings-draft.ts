import type {
  OidcSettings,
  UpdateOidcSettingsInput,
} from "@/lib/types/settings";
import { parseOidcGroups, parseOidcScopes } from "./oidc-login.ts";

/** The OpenID Connect settings form as typed, before it is saved. */
export type OidcSettingsDraft = {
  enabled: boolean;
  displayName: string;
  issuerUrl: string;
  clientId: string;
  /** A new secret; empty keeps the saved one unless `clearClientSecret` is set. */
  clientSecret: string;
  /** Remove the saved secret on save. */
  clearClientSecret: boolean;
  /** Extra scopes, separated by spaces or commas. */
  scopes: string;
  groupsClaim: string;
  /** Group names separated by commas or new lines. */
  allowedGroups: string;
  adminGroups: string;
  autoCreateUsers: boolean;
};

export function oidcDraftFromSettings(
  settings: OidcSettings,
): OidcSettingsDraft {
  return {
    enabled: settings.enabled,
    displayName: settings.displayName,
    issuerUrl: settings.issuerUrl,
    clientId: settings.clientId,
    clientSecret: "",
    clearClientSecret: false,
    scopes: settings.scopes.join(" "),
    groupsClaim: settings.groupsClaim,
    allowedGroups: settings.allowedGroups.join(", "),
    adminGroups: settings.adminGroups.join(", "),
    autoCreateUsers: settings.autoCreateUsers,
  };
}

/**
 * The save input for a draft. `clientSecret` is left out to keep the saved
 * secret, is the new value when one was typed, and is an empty string only
 * when the user asked to clear it.
 */
export function oidcSettingsInputFromDraft(
  draft: OidcSettingsDraft,
): UpdateOidcSettingsInput {
  const input: UpdateOidcSettingsInput = {
    enabled: draft.enabled,
    displayName: draft.displayName.trim(),
    issuerUrl: draft.issuerUrl.trim(),
    clientId: draft.clientId.trim(),
    scopes: parseOidcScopes(draft.scopes),
    groupsClaim: draft.groupsClaim.trim(),
    allowedGroups: parseOidcGroups(draft.allowedGroups),
    adminGroups: parseOidcGroups(draft.adminGroups),
    autoCreateUsers: draft.autoCreateUsers,
  };
  if (draft.clearClientSecret) {
    input.clientSecret = "";
  } else if (draft.clientSecret !== "") {
    input.clientSecret = draft.clientSecret;
  }
  return input;
}

/** Whether saving the draft would change anything. */
export function oidcDraftChanged(
  settings: OidcSettings,
  draft: OidcSettingsDraft,
): boolean {
  const input = oidcSettingsInputFromDraft(draft);
  if (input.clientSecret !== undefined) return true;
  return (
    input.enabled !== settings.enabled ||
    input.displayName !== settings.displayName ||
    input.issuerUrl !== settings.issuerUrl ||
    input.clientId !== settings.clientId ||
    input.groupsClaim !== settings.groupsClaim ||
    input.autoCreateUsers !== settings.autoCreateUsers ||
    !sameList(input.scopes, settings.scopes) ||
    !sameList(input.allowedGroups, settings.allowedGroups) ||
    !sameList(input.adminGroups, settings.adminGroups)
  );
}

function sameList(left: string[], right: string[]): boolean {
  return (
    left.length === right.length &&
    left.every((value, index) => value === right[index])
  );
}
