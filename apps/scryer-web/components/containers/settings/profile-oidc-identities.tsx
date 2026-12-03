import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router";
import { useClient } from "urql";
import { toast } from "sonner";
import { LogIn } from "lucide-react";
import { ConfirmDialog } from "@/components/common/confirm-dialog";
import { LoadingMark } from "@/components/common/loading-mark";
import { Button } from "@/components/ui/button";
import { SettingsProfileCard } from "@/components/views/settings/settings-profile-section";
import { useTranslate } from "@/lib/context/translate-context";
import { useUiDateTimeFormat } from "@/lib/context/ui-settings-context";
import { userFacingGraphQlErrorMessage } from "@/lib/graphql/error-message";
import {
  startOidcLinkMutation,
  unlinkOidcIdentityMutation,
} from "@/lib/graphql/mutations";
import { myOidcIdentitiesQuery } from "@/lib/graphql/queries";
import { getRuntimeBackendUrl } from "@/lib/runtime-config";
import type { OidcIdentity, OidcLoginOption } from "@/lib/types/settings";
import { formatUiDateTime } from "@/lib/utils/date-format";
import { selectorId } from "@/lib/utils/dom-ids";
import { oidcReasonMessage } from "@/lib/utils/oidc-error-message";
import {
  OIDC_ERROR_PARAM,
  OIDC_LINK_RESULT_PARAM,
  oidcIssuerHost,
  readOidcErrorCode,
  resolveOidcStartUrl,
} from "@/lib/utils/oidc-login";

const ROW_CARD_CLASS =
  "flex flex-col gap-3 rounded-[12px] border border-[var(--scry-line2)] bg-[var(--scry-card2)] p-4 md:flex-row md:items-center md:justify-between";
const MUTED_TEXT_CLASS = "text-sm text-[var(--scry-muted3)]";

function identityLabel(identity: OidcIdentity): string {
  return (
    identity.username ||
    identity.email ||
    identity.displayName ||
    oidcIssuerHost(identity.issuer)
  );
}

/**
 * Reports the outcome of an account link the server redirected back with
 * (`?oidc=linked` or `?oidc_error=REASON`) and takes the parameters out of the
 * address, so a reload does not report it again.
 */
export function useOidcLinkResult() {
  const location = useLocation();
  const navigate = useNavigate();
  const t = useTranslate();
  // The history entry already reported, so a re-render before the address
  // is replaced does not report it twice.
  const reportedKey = useRef<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const linked = params.get(OIDC_LINK_RESULT_PARAM) === "linked";
    const failed = params.has(OIDC_ERROR_PARAM);
    if (!linked && !failed) return;
    if (reportedKey.current === location.key) return;
    reportedKey.current = location.key;
    if (failed) {
      toast.error(
        oidcReasonMessage(
          readOidcErrorCode(params),
          t,
          t("profile.oidcLinkFailed"),
        ),
      );
    } else {
      toast.success(t("profile.oidcLinked"));
    }
    params.delete(OIDC_LINK_RESULT_PARAM);
    params.delete(OIDC_ERROR_PARAM);
    const search = params.toString();
    navigate(
      {
        pathname: location.pathname,
        search: search ? `?${search}` : "",
        hash: location.hash,
      },
      { replace: true, state: location.state },
    );
  }, [
    location.hash,
    location.key,
    location.pathname,
    location.search,
    location.state,
    navigate,
    t,
  ]);
}

/** Settings → Profile: the single sign-on accounts linked to the signed-in user. */
export function ProfileOidcIdentities({
  loginOption,
  onReauthenticationRequired,
}: {
  loginOption: OidcLoginOption;
  /**
   * Opens the account-security verification dialog when the server asks for
   * a fresh verification; returns whether it did. The user then retries.
   */
  onReauthenticationRequired?: (error: unknown) => boolean;
}) {
  const client = useClient();
  const t = useTranslate();
  const dateTimeFormat = useUiDateTimeFormat();
  const [identities, setIdentities] = useState<OidcIdentity[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retry, setRetry] = useState(0);
  const [actionError, setActionError] = useState<string | null>(null);
  const [linking, setLinking] = useState(false);
  const [unlinkTarget, setUnlinkTarget] = useState<OidcIdentity | null>(null);
  const [unlinking, setUnlinking] = useState(false);
  const name = loginOption.displayName;

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    void client
      .query<{ myOidcIdentities?: OidcIdentity[] }>(
        myOidcIdentitiesQuery,
        {},
        { requestPolicy: "network-only" },
      )
      .toPromise()
      .then(({ data, error }) => {
        if (cancelled) return;
        if (error) throw error;
        setIdentities(data?.myOidcIdentities ?? []);
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        setLoadError(
          userFacingGraphQlErrorMessage(error, t("profile.oidcLoadFailed"), t),
        );
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, retry, t]);

  // Back from the provider's page restores this page from the back/forward
  // cache with the link still pending; let the button be used again.
  useEffect(() => {
    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted) setLinking(false);
    };
    window.addEventListener("pageshow", handlePageShow);
    return () => window.removeEventListener("pageshow", handlePageShow);
  }, []);

  const handleLink = useCallback(async () => {
    setActionError(null);
    setLinking(true);
    try {
      const { data, error } = await client
        .mutation<{ startOidcLink?: { startPath: string } }>(
          startOidcLinkMutation,
          {},
        )
        .toPromise();
      if (error || !data?.startOidcLink) {
        throw error ?? new Error(t("profile.oidcLinkFailed"));
      }
      const url = resolveOidcStartUrl(
        data.startOidcLink.startPath,
        getRuntimeBackendUrl,
      );
      if (!url) throw new Error(t("profile.oidcLinkFailed"));
      window.location.assign(url);
    } catch (error) {
      if (onReauthenticationRequired?.(error)) {
        setLinking(false);
        return;
      }
      setActionError(
        userFacingGraphQlErrorMessage(error, t("profile.oidcLinkFailed"), t),
      );
      setLinking(false);
    }
  }, [client, onReauthenticationRequired, t]);

  const handleUnlink = useCallback(async () => {
    if (!unlinkTarget) return;
    setActionError(null);
    setUnlinking(true);
    try {
      const { data, error } = await client
        .mutation<{ unlinkOidcIdentity?: boolean }, { id: string }>(
          unlinkOidcIdentityMutation,
          { id: unlinkTarget.id },
        )
        .toPromise();
      if (error || !data?.unlinkOidcIdentity) {
        throw error ?? new Error(t("profile.oidcUnlinkFailed"));
      }
      setIdentities((current) =>
        current.filter((identity) => identity.id !== unlinkTarget.id),
      );
      toast.success(t("profile.oidcUnlinked"));
    } catch (error) {
      if (onReauthenticationRequired?.(error)) return;
      setActionError(
        userFacingGraphQlErrorMessage(error, t("profile.oidcUnlinkFailed"), t),
      );
    } finally {
      setUnlinking(false);
      setUnlinkTarget(null);
    }
  }, [client, onReauthenticationRequired, t, unlinkTarget]);

  return (
    <div className="pt-4 text-sm text-[var(--scry-body)]">
      <SettingsProfileCard
        id="settings-profile-oidc"
        title={t("profile.oidcTitle")}
      >
        {loading ? (
          <p role="status" className="flex items-center gap-2">
            <LoadingMark className="h-4 w-4" />
            {t("label.loading")}
          </p>
        ) : loadError ? (
          <div role="alert" className="space-y-2">
            <p className="text-[var(--scry-danger-text)]">{loadError}</p>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setRetry((value) => value + 1)}
            >
              {t("lists.action.retry")}
            </Button>
          </div>
        ) : identities.length === 0 ? (
          <div className="space-y-3">
            <p className={MUTED_TEXT_CLASS}>
              {t("profile.oidcDescription", { name })}
            </p>
            <Button
              id="settings-profile-oidc-link"
              type="button"
              variant="outline"
              disabled={linking}
              onClick={() => void handleLink()}
              className="w-fit max-w-full"
            >
              {linking ? (
                <LoadingMark className="h-4 w-4" />
              ) : (
                <LogIn className="h-4 w-4" aria-hidden="true" />
              )}
              <span className="min-w-0 truncate">
                {t("profile.oidcLink", { name })}
              </span>
            </Button>
          </div>
        ) : (
          <div className="space-y-3">
            {identities.map((identity) => (
              <div
                key={identity.id}
                id={selectorId("settings-profile-oidc-identity", identity.id)}
                className={ROW_CARD_CLASS}
              >
                <div className="min-w-0 space-y-1">
                  <div className="truncate font-medium text-[var(--scry-ink2)]">
                    {name} · {identityLabel(identity)}
                  </div>
                  <div className={`${MUTED_TEXT_CLASS} break-all`}>
                    {oidcIssuerHost(identity.issuer)}
                  </div>
                  <div className={MUTED_TEXT_CLASS}>
                    {identity.lastLoginAt
                      ? t("profile.oidcLastSignIn", {
                          date: formatUiDateTime(
                            identity.lastLoginAt,
                            dateTimeFormat,
                            { fallback: identity.lastLoginAt },
                          ),
                        })
                      : t("profile.oidcNeverSignedIn")}
                  </div>
                </div>
                <Button
                  id={selectorId("settings-profile-oidc-unlink", identity.id)}
                  type="button"
                  variant="outline"
                  disabled={unlinking}
                  onClick={() => {
                    setActionError(null);
                    setUnlinkTarget(identity);
                  }}
                  className="w-fit"
                >
                  {t("profile.unlinkAccount")}
                </Button>
              </div>
            ))}
          </div>
        )}
        {actionError ? (
          <p
            id="settings-profile-oidc-error"
            role="alert"
            className="text-sm text-[var(--scry-danger-text)]"
          >
            {actionError}
          </p>
        ) : null}
      </SettingsProfileCard>
      <ConfirmDialog
        open={unlinkTarget !== null}
        contentId="settings-profile-oidc-unlink-dialog"
        title={t("profile.oidcUnlinkTitle")}
        description={t("profile.oidcUnlinkDescription", { name })}
        confirmLabel={t("profile.unlinkAccount")}
        cancelLabel={t("label.cancel")}
        confirmButtonId="settings-profile-oidc-unlink-confirm"
        cancelButtonId="settings-profile-oidc-unlink-cancel"
        isBusy={unlinking}
        onConfirm={handleUnlink}
        onCancel={() => setUnlinkTarget(null)}
      />
    </div>
  );
}
