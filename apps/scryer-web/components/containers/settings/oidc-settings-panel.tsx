import * as React from "react";
import { useClient } from "urql";
import { toast } from "sonner";
import {
  OIDC_REDIRECT_URI_FIELD_ID,
  OidcSettingsSection,
} from "@/components/views/settings/oidc-settings-section";
import {
  testOidcDiscoveryMutation,
  updateOidcSettingsMutation,
} from "@/lib/graphql/mutations";
import { oidcSettingsQuery } from "@/lib/graphql/queries";
import { userFacingGraphQlErrorMessage } from "@/lib/graphql/error-message";
import { useTranslate } from "@/lib/context/translate-context";
import type {
  OidcSettings,
  UpdateOidcSettingsInput,
} from "@/lib/types/settings";
import { copyText, selectFieldById } from "@/lib/utils/clipboard";
import {
  oidcDraftChanged,
  oidcDraftFromSettings,
  oidcSettingsInputFromDraft,
  type OidcSettingsDraft,
} from "@/lib/utils/oidc-settings-draft";

const EMPTY_DRAFT: OidcSettingsDraft = {
  enabled: false,
  displayName: "",
  issuerUrl: "",
  clientId: "",
  clientSecret: "",
  clearClientSecret: false,
  scopes: "",
  groupsClaim: "",
  allowedGroups: "",
  adminGroups: "",
  autoCreateUsers: false,
};

/** Settings → Security: OpenID Connect single sign-on. */
export function OidcSettingsPanel() {
  const client = useClient();
  const t = useTranslate();
  const [settings, setSettings] = React.useState<OidcSettings | null>(null);
  const [draft, setDraft] = React.useState<OidcSettingsDraft>(EMPTY_DRAFT);
  const [loading, setLoading] = React.useState(true);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [reloadKey, setReloadKey] = React.useState(0);
  const [saving, setSaving] = React.useState(false);
  const [testingDiscovery, setTestingDiscovery] = React.useState(false);
  const [discoveredIssuer, setDiscoveredIssuer] = React.useState<string | null>(
    null,
  );
  const [discoveryError, setDiscoveryError] = React.useState<string | null>(
    null,
  );

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    void client
      .query<{ oidcSettings?: OidcSettings }>(
        oidcSettingsQuery,
        {},
        { requestPolicy: "network-only" },
      )
      .toPromise()
      .then(({ data, error }) => {
        if (cancelled) return;
        if (error || !data?.oidcSettings) {
          throw error ?? new Error(t("settings.oidcLoadFailed"));
        }
        setSettings(data.oidcSettings);
        setDraft(oidcDraftFromSettings(data.oidcSettings));
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        setLoadError(
          userFacingGraphQlErrorMessage(error, t("settings.oidcLoadFailed"), t),
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, reloadKey, t]);

  const handleDraftChange = React.useCallback(
    (patch: Partial<OidcSettingsDraft>) => {
      setDraft((current) => ({ ...current, ...patch }));
      if (patch.issuerUrl !== undefined) {
        setDiscoveredIssuer(null);
        setDiscoveryError(null);
      }
    },
    [],
  );

  const handleSave = React.useCallback(async () => {
    if (saving) return;
    setSaving(true);
    try {
      const { data, error } = await client
        .mutation<
          { updateOidcSettings?: OidcSettings },
          { input: UpdateOidcSettingsInput }
        >(updateOidcSettingsMutation, {
          input: oidcSettingsInputFromDraft(draft),
        })
        .toPromise();
      if (error || !data?.updateOidcSettings) {
        throw error ?? new Error(t("settings.oidcSaveFailed"));
      }
      setSettings(data.updateOidcSettings);
      setDraft(oidcDraftFromSettings(data.updateOidcSettings));
      toast.success(t("settings.oidcSaved"));
    } catch (error) {
      toast.error(
        userFacingGraphQlErrorMessage(error, t("settings.oidcSaveFailed"), t),
      );
    } finally {
      setSaving(false);
    }
  }, [client, draft, saving, t]);

  const handleTestDiscovery = React.useCallback(async () => {
    setTestingDiscovery(true);
    setDiscoveredIssuer(null);
    setDiscoveryError(null);
    try {
      const issuerUrl = draft.issuerUrl.trim();
      const { data, error } = await client
        .mutation<
          { testOidcDiscovery?: { issuer: string } },
          { issuerUrl: string | null }
        >(testOidcDiscoveryMutation, { issuerUrl: issuerUrl || null })
        .toPromise();
      if (error || !data?.testOidcDiscovery) {
        throw error ?? new Error(t("settings.oidcDiscoveryFailed"));
      }
      setDiscoveredIssuer(data.testOidcDiscovery.issuer);
    } catch (error) {
      setDiscoveryError(
        userFacingGraphQlErrorMessage(
          error,
          t("settings.oidcDiscoveryFailed"),
          t,
        ),
      );
    } finally {
      setTestingDiscovery(false);
    }
  }, [client, draft.issuerUrl, t]);

  const handleCopyRedirectUri = React.useCallback(async () => {
    const redirectUri = settings?.redirectUri;
    if (!redirectUri) return;
    if (await copyText(redirectUri)) {
      toast.success(t("settings.oidcRedirectUriCopied"));
    } else {
      selectFieldById(OIDC_REDIRECT_URI_FIELD_ID);
      toast.error(t("settings.oidcCopyFailed"));
    }
  }, [settings?.redirectUri, t]);

  return (
    <OidcSettingsSection
      settings={settings}
      draft={draft}
      loading={loading}
      loadError={loadError}
      saving={saving}
      dirty={settings !== null && oidcDraftChanged(settings, draft)}
      testingDiscovery={testingDiscovery}
      discoveredIssuer={discoveredIssuer}
      discoveryError={discoveryError}
      onDraftChange={handleDraftChange}
      onSave={() => void handleSave()}
      onTestDiscovery={() => void handleTestDiscovery()}
      onCopyRedirectUri={() => void handleCopyRedirectUri()}
      onRetry={() => setReloadKey((key) => key + 1)}
    />
  );
}
