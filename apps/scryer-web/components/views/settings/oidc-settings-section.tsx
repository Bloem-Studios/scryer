import { Copy } from "lucide-react";
import { InfoHelp } from "@/components/common/info-help";
import { LoadingMark } from "@/components/common/loading-mark";
import { Button } from "@/components/ui/button";
import { CheckboxField } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useTranslate } from "@/lib/context/translate-context";
import type { OidcSettings } from "@/lib/types/settings";
import type { OidcSettingsDraft } from "@/lib/utils/oidc-settings-draft";

const PANEL_CLASS =
  "overflow-hidden rounded-[14px] border border-[var(--scry-border)] bg-[var(--scry-surf)] shadow-[0_10px_24px_rgba(0,0,0,0.16)]";
const PANEL_HEADER_CLASS =
  "border-b border-[var(--scry-border3)] bg-[linear-gradient(180deg,rgba(255,255,255,0.035),rgba(255,255,255,0))] px-4 py-3";
const PANEL_TITLE_CLASS = "text-[15px] font-semibold text-[var(--scry-ink2)]";
const HELP_TEXT_CLASS = "text-xs text-[var(--scry-muted3)]";
const FIELD_CLASS = "min-w-0 space-y-1.5";

export const OIDC_REDIRECT_URI_FIELD_ID = "security-oidc-redirect-uri";

type OidcSettingsSectionProps = {
  settings: OidcSettings | null;
  draft: OidcSettingsDraft;
  loading: boolean;
  loadError: string | null;
  saving: boolean;
  dirty: boolean;
  testingDiscovery: boolean;
  discoveredIssuer: string | null;
  discoveryError: string | null;
  onDraftChange: (patch: Partial<OidcSettingsDraft>) => void;
  onSave: () => void;
  onTestDiscovery: () => void;
  onCopyRedirectUri: () => void;
  onRetry: () => void;
};

export function OidcSettingsSection({
  settings,
  draft,
  loading,
  loadError,
  saving,
  dirty,
  testingDiscovery,
  discoveredIssuer,
  discoveryError,
  onDraftChange,
  onSave,
  onTestDiscovery,
  onCopyRedirectUri,
  onRetry,
}: OidcSettingsSectionProps) {
  const t = useTranslate();
  const busy = loading || saving;

  return (
    <section id="settings-security-oidc" className={PANEL_CLASS}>
      <div className={PANEL_HEADER_CLASS}>
        <h3 className={PANEL_TITLE_CLASS}>{t("settings.oidcTitle")}</h3>
      </div>
      <div className="space-y-4 p-4 text-sm">
        <p className={HELP_TEXT_CLASS}>{t("settings.oidcHelp")}</p>

        {loading && !settings ? (
          <p role="status" className="flex items-center gap-2">
            <LoadingMark className="h-4 w-4" />
            {t("label.loading")}
          </p>
        ) : loadError && !settings ? (
          <div role="alert" className="space-y-2">
            <p className="text-[var(--scry-danger-text)]">{loadError}</p>
            <Button
              id="security-oidc-retry"
              type="button"
              size="sm"
              variant="outline"
              onClick={onRetry}
            >
              {t("lists.action.retry")}
            </Button>
          </div>
        ) : settings ? (
          <form
            id="security-oidc-form"
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              onSave();
            }}
          >
            <CheckboxField
              id="security-oidc-enabled"
              checked={draft.enabled}
              disabled={busy}
              onCheckedChange={(checked) =>
                onDraftChange({ enabled: checked === true })
              }
              label={t("settings.oidcEnabled")}
              className="max-w-full rounded-[10px] bg-[var(--scry-inset)] px-3 py-3"
            />

            <div className="grid gap-4 sm:grid-cols-2">
              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-display-name">
                  {t("settings.oidcDisplayName")}
                </Label>
                <Input
                  id="security-oidc-display-name"
                  value={draft.displayName}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ displayName: event.target.value })
                  }
                />
                <p className={HELP_TEXT_CLASS}>
                  {t("settings.oidcDisplayNameHelp")}
                </p>
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-issuer-url">
                  {t("settings.oidcIssuerUrl")}
                </Label>
                <Input
                  id="security-oidc-issuer-url"
                  type="url"
                  inputMode="url"
                  spellCheck={false}
                  autoCapitalize="none"
                  value={draft.issuerUrl}
                  disabled={busy}
                  placeholder="https://auth.example.com/application/o/scryer/"
                  onChange={(event) =>
                    onDraftChange({ issuerUrl: event.target.value })
                  }
                />
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    id="security-oidc-test-discovery"
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={
                      busy ||
                      testingDiscovery ||
                      (draft.issuerUrl.trim() === "" &&
                        settings.issuerUrl === "")
                    }
                    onClick={onTestDiscovery}
                  >
                    {testingDiscovery ? (
                      <LoadingMark className="h-4 w-4" />
                    ) : null}
                    {t("settings.oidcTestDiscovery")}
                  </Button>
                </div>
                <div aria-live="polite">
                  {discoveredIssuer ? (
                    <p
                      id="security-oidc-discovery-result"
                      className="break-all text-xs text-[var(--scry-success-text)]"
                    >
                      {t("settings.oidcDiscoveryOk", {
                        issuer: discoveredIssuer,
                      })}
                    </p>
                  ) : discoveryError ? (
                    <p
                      id="security-oidc-discovery-error"
                      className="text-xs text-[var(--scry-danger-text)]"
                    >
                      {discoveryError}
                    </p>
                  ) : null}
                </div>
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-client-id">
                  {t("settings.oidcClientId")}
                </Label>
                <Input
                  id="security-oidc-client-id"
                  spellCheck={false}
                  autoCapitalize="none"
                  value={draft.clientId}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ clientId: event.target.value })
                  }
                />
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-client-secret">
                  {t("settings.oidcClientSecret")}
                </Label>
                <Input
                  id="security-oidc-client-secret"
                  type="password"
                  autoComplete="new-password"
                  ignorePasswordManagers
                  value={draft.clientSecret}
                  disabled={busy || draft.clearClientSecret}
                  placeholder={
                    settings.clientSecretSet && !draft.clearClientSecret
                      ? t("settings.oidcClientSecretSaved")
                      : undefined
                  }
                  onChange={(event) =>
                    onDraftChange({ clientSecret: event.target.value })
                  }
                />
                {settings.clientSecretSet ? (
                  <div className="flex flex-wrap items-center gap-2">
                    {draft.clearClientSecret ? (
                      <>
                        <p className="text-xs text-[var(--scry-warning-text)]">
                          {t("settings.oidcClientSecretWillClear")}
                        </p>
                        <Button
                          id="security-oidc-keep-secret"
                          type="button"
                          size="sm"
                          variant="link"
                          disabled={busy}
                          onClick={() =>
                            onDraftChange({ clearClientSecret: false })
                          }
                        >
                          {t("settings.oidcClientSecretKeep")}
                        </Button>
                      </>
                    ) : (
                      <>
                        <p className={HELP_TEXT_CLASS}>
                          {t("settings.oidcClientSecretKeepHelp")}
                        </p>
                        <Button
                          id="security-oidc-clear-secret"
                          type="button"
                          size="sm"
                          variant="link"
                          disabled={busy}
                          onClick={() =>
                            onDraftChange({
                              clearClientSecret: true,
                              clientSecret: "",
                            })
                          }
                        >
                          {t("settings.oidcClientSecretClear")}
                        </Button>
                      </>
                    )}
                  </div>
                ) : null}
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-scopes">
                  {t("settings.oidcScopes")}
                </Label>
                <Input
                  id="security-oidc-scopes"
                  spellCheck={false}
                  autoCapitalize="none"
                  value={draft.scopes}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ scopes: event.target.value })
                  }
                />
                <p className={HELP_TEXT_CLASS}>
                  {t("settings.oidcScopesHelp")}
                </p>
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-groups-claim">
                  {t("settings.oidcGroupsClaim")}
                </Label>
                <Input
                  id="security-oidc-groups-claim"
                  spellCheck={false}
                  autoCapitalize="none"
                  value={draft.groupsClaim}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ groupsClaim: event.target.value })
                  }
                />
                <p className={HELP_TEXT_CLASS}>
                  {t("settings.oidcGroupsClaimHelp")}
                </p>
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-allowed-groups">
                  {t("settings.oidcAllowedGroups")}
                </Label>
                <Input
                  id="security-oidc-allowed-groups"
                  spellCheck={false}
                  value={draft.allowedGroups}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ allowedGroups: event.target.value })
                  }
                />
                <p className={HELP_TEXT_CLASS}>
                  {t("settings.oidcAllowedGroupsHelp")}
                </p>
              </div>

              <div className={FIELD_CLASS}>
                <Label htmlFor="security-oidc-admin-groups">
                  {t("settings.oidcAdminGroups")}
                </Label>
                <Input
                  id="security-oidc-admin-groups"
                  spellCheck={false}
                  value={draft.adminGroups}
                  disabled={busy}
                  onChange={(event) =>
                    onDraftChange({ adminGroups: event.target.value })
                  }
                />
                <p className={HELP_TEXT_CLASS}>
                  {t("settings.oidcAdminGroupsHelp")}
                </p>
              </div>
            </div>

            <CheckboxField
              id="security-oidc-auto-create-users"
              checked={draft.autoCreateUsers}
              disabled={busy}
              onCheckedChange={(checked) =>
                onDraftChange({ autoCreateUsers: checked === true })
              }
              label={t("settings.oidcAutoCreateUsers")}
              labelAccessory={
                <InfoHelp
                  ariaLabel={t("settings.oidcAutoCreateUsers")}
                  text={t("settings.oidcAutoCreateUsersHelp")}
                />
              }
              className="max-w-full rounded-[10px] bg-[var(--scry-inset)] px-3 py-3"
            />

            <div className={FIELD_CLASS}>
              <Label htmlFor={OIDC_REDIRECT_URI_FIELD_ID}>
                {t("settings.oidcRedirectUri")}
              </Label>
              {settings.redirectUri ? (
                <>
                  <div className="flex min-w-0 items-center gap-2">
                    <Input
                      id={OIDC_REDIRECT_URI_FIELD_ID}
                      readOnly
                      value={settings.redirectUri}
                      className="min-w-0 flex-1 font-mono"
                      onFocus={(event) => event.currentTarget.select()}
                    />
                    <Button
                      id="security-oidc-copy-redirect-uri"
                      type="button"
                      size="icon-lg"
                      variant="outline"
                      aria-label={t("settings.oidcCopyRedirectUri")}
                      title={t("settings.oidcCopyRedirectUri")}
                      className="shrink-0"
                      onClick={onCopyRedirectUri}
                    >
                      <Copy className="h-4 w-4" aria-hidden="true" />
                    </Button>
                  </div>
                  <p className={HELP_TEXT_CLASS}>
                    {t("settings.oidcRedirectUriHelp")}
                  </p>
                </>
              ) : (
                <p
                  id={OIDC_REDIRECT_URI_FIELD_ID}
                  className="rounded-lg border border-[var(--scry-warning-border)] bg-[var(--scry-warning-bg)] p-3 text-xs text-muted-foreground"
                >
                  {t("settings.oidcRedirectUriNeedsPublicUrl")}
                </p>
              )}
            </div>

            <div className="flex justify-end">
              <Button
                id="security-oidc-save"
                type="submit"
                disabled={busy || !dirty}
              >
                {saving ? <LoadingMark className="h-4 w-4" /> : null}
                {t("label.save")}
              </Button>
            </div>
          </form>
        ) : null}
      </div>
    </section>
  );
}
