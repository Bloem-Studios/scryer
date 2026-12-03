# Permissions by area

Key carries the app permissions of the account that created it. Never
account-management rights: creating, listing or revoking keys, and changing
one's own password or MFA, need interactive sign-in.

Config = yes: call also needs MFA step-up when form login is on and
**Require MFA step-up for configuration changes** is enabled. An API key can
never satisfy it; call fails with `MFA_STEP_UP_REQUIRED` (or
`TOTP_ENROLLMENT_REQUIRED` if the account has no authenticator). Config = no:
permission check only.

| Area | Operations | Permission | Config |
|---|---|---|---|
| Identity check | `me` | any key | no |
| Rule sets | `validateRuleSet`, `testRuleSet`, `createRuleSet`, `updateRuleSet`, `toggleRuleSet`, `translateArrCustomFormats` | `MANAGE_CATALOG_SETTINGS` | yes |
| Rule sets (read) | `ruleSets`, `ruleSet` | any key | no |
| Libraries: create | `createLibrary` | `MANAGE_CATALOG_SETTINGS` | yes |
| Libraries: edit, scan | `updateLibrary`, `setLibraryFullHashBackfill`, `scanLibrary` | manage-library grant on that library | no |
| Quality profiles | `saveQualityProfileSettings` | `MANAGE_CATALOG_SETTINGS` | yes |
| Delay profiles | `upsertDelayProfile` | `MANAGE_CATALOG_SETTINGS` | yes |
| Indexer and client routing | `updateIndexerRouting`, `updateDownloadClientRouting` | `MANAGE_CATALOG_SETTINGS` | yes |
| Tag definitions | `createTitleTagDefinition` | `MANAGE_CATALOG_SETTINGS` | yes |
| Media settings | `updateMediaSettings` | `MANAGE_CATALOG_SETTINGS` | no |
| Download client config | `updateDownloadClientConfig` | `MANAGE_SYSTEM_SETTINGS` | yes |
| Arr import: connection test, warm-up, preview | `validateExternalImportConnection` (Sonarr, Radarr), `startExternalImportArrSourceWarmup`, `previewExternalImport` | `MANAGE_CATALOG_SETTINGS` | no |
| Arr import: Prowlarr | `validateExternalImportConnection` (Prowlarr), `startExternalImportProwlarrWarmup` | `MANAGE_SYSTEM_SETTINGS` (warm-up also needs `MANAGE_CATALOG_SETTINGS`) | no |
| Arr import: create indexers and clients | `startExternalImportSources`, `externalImportSourceStatus`, `retryExternalImportSources`, `skipExternalImportSource` | `MANAGE_SYSTEM_SETTINGS` | yes |
| Notifications | `createNotificationChannel` | `MANAGE_SYSTEM_SETTINGS` | yes |
| Arr import: finalize | `finalizeExternalImport` | `MANAGE_CATALOG_SETTINGS` | no |
| Rule import from Sonarr or Radarr: start | `startExternalRuleImport` | `MANAGE_CATALOG_SETTINGS` | yes |
| Rule import: report (own runs only) | `externalRuleImportStatus` | what that run's source needs to start: `MANAGE_CATALOG_SETTINGS` for Sonarr or Radarr, `MANAGE_SYSTEM_SETTINGS` for Maintainerr | yes |
| Rule import from Maintainerr: start | `startExternalRuleImport` (source `MAINTAINERR`, no API key) | `MANAGE_SYSTEM_SETTINGS`; a group reading facts about people saves only with `MANAGE_PERMISSIONS` too | yes |
| Users, permissions, lists | user and list operations | `MANAGE_USERS`, `MANAGE_PERMISSIONS`, `MANAGE_LISTS` | varies |
| Single sign-on settings (read) | `oidcSettings` | `MANAGE_SYSTEM_SETTINGS` | no |
| Single sign-on settings (test, save) | `testOidcDiscovery`, `updateOidcSettings` | `MANAGE_SYSTEM_SETTINGS` | yes |
| Single sign-on login option | `externalAuthRuntimeSettings { oidc { displayName } }` | none (login page reads it) | no |
| Single sign-on accounts | `myOidcIdentities` (own links), `loginWithOidc` (ticket from the browser callback), `startOidcLink`, `unlinkOidcIdentity` | own account; link and unlink need an interactive session with a fresh account-security check, so a key cannot run them | no |

Library-scoped reads (titles, scans) respect per-library grants: an account
that cannot see a library sees none of its titles through the key either.

On `UNAUTHORIZED`, name the missing permission from this table and stop. Do
not look for another account or key.
