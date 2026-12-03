# Tessera: a fork of Scryer

Tessera is a fork of **[Scryer](https://github.com/scryer-media/scryer)**, the self-hosted media manager for
movies, series and anime made by the [Scryer project](https://www.scryer.media). It is not Scryer, and the Scryer
project neither makes, endorses nor supports it.

## Thank you

Scryer is the work of its maintainers and contributors: the monitoring, searching and importing, the anime
handling, the plugin system, the interface and its translations, the release engineering. This fork builds on all
of it and changes very little. Thank you for making Scryer and for publishing it as free software.

If Tessera is useful to you, please support the people who made it possible:
[donate](https://www.scryer.media/scryer/donate/) or
[sponsor on Open Collective](https://opencollective.com/scryer-media/projects/scryer).

## Where to ask for help

Problems with Tessera, its single sign-on or its builds belong here:
[Bloem-Studios/tessera issues](https://github.com/Bloem-Studios/tessera/issues). Please do not take them to the
Scryer project. If something also goes wrong in an official Scryer build, it is an upstream problem, and their
[GitHub](https://github.com/scryer-media/scryer/issues), [Discord](https://discord.gg/SQmtZTanqm) and
[Reddit](https://www.reddit.com/r/scryer_media/) are the places to report it.

## What the fork changes

The fork is based on Scryer **0.23.3** (upstream commit `dcfbc6c72`). Everything not listed here is upstream's,
unchanged.

### Single sign-on with OpenID Connect

People can sign in through an OpenID Connect provider such as Authentik, Keycloak, Authelia or Pocket ID, next to
Scryer's own password and passkey login. The guide is [docs/single-sign-on.md](docs/single-sign-on.md).

- **Sign-in:** the authorization code flow with PKCE (S256), a nonce and a browser-bound state cookie. ID tokens are
  checked for signature (RS, PS, ES and EdDSA algorithms; never HMAC or unsigned), issuer, audience, expiry and
  nonce.
- **Settings:** a card under Settings → Security & Access, stored encrypted like Scryer's other secrets.
- **Users:** provider accounts are linked to Scryer users by issuer and subject, never by name or email. Unknown
  accounts can be created on first sign-in. An allowed-groups list limits who may sign in, and an admin-groups list
  makes members administrators.
- **Account linking:** existing users link and unlink a provider account from their profile, behind Scryer's
  account-security check. Scryer will not unlink a user's last way to sign in.
- **Errors:** every failure has an `OIDC_*` reason code with a translated message in all fourteen languages.

Where it lives:

| Area | Files |
|---|---|
| Rules and use cases | `crates/scryer-application/src/security/oidc.rs`, reason codes in `error_reasons.rs` |
| Protocol client and storage | `crates/scryer-infrastructure-identity/src/oidc.rs`, `users/oidc_store.rs` |
| Browser routes and GraphQL | `crates/scryer/src/oidc_routes.rs`, `api/graphql/schema.graphql` |
| Database | migration 377 `user_oidc_identities` (SQLite and PostgreSQL), included in backups |
| Web interface | `src/pages/login.tsx`, the security settings card, `profile-oidc-identities.tsx`, 73 strings per language |
| Operator skills | the OIDC sections in `skills/scryer-troubleshoot` and `skills/scryer-connect` |

Database migration 377 is the fork's own. An official Scryer build refuses to start on a database the fork has used,
so back up before you switch ([details](docs/building-from-source.md#before-you-switch-an-existing-install)).

### The name Tessera, building and images

- **[docs/building-from-source.md](docs/building-from-source.md)** explains how to build and run the fork, since
  official releases and images do not contain it.
- **CI** runs on Forgejo Actions (`.forgejo/workflows/build.yml`): the web checks, the single sign-on tests, and the
  container image. Upstream's GitHub workflows are kept for merging, but they do not run here.
- **Container image:** `ghcr.io/bloem-studios/tessera`, from `docker/fork.Dockerfile`: Debian-based, with the same
  `/config` layout and environment as Scryer's image.
- **The name:** the Scryer name and logo are the Scryer project's trademarks ([TRADEMARK.md](TRADEMARK.md)), so
  the fork has its own: Tessera, with a four-tile mosaic logo. The repository, README and docs use it, the Scryer
  logo files in the web interface are replaced by Tessera's, and the Scryer brand images under `docs/img` are
  removed. The code keeps Scryer's names (crates, the `scryer` binary, `SCRYER_*` settings, the text in the
  source) so that upstream merges stay clean and existing setups keep working; `scripts/rebrand.py` renames the
  text in a throwaway copy at build time. See [branding/README.md](branding/README.md).
- **Self-upgrade off:** the image sets `SCRYER_DISABLE_SELF_UPGRADE=true`, because Scryer's updater installs
  official releases, which would replace the fork.

### Documentation

This file, a README of Tessera's own (Scryer's README is at
[github.com/scryer-media/scryer](https://github.com/scryer-media/scryer)), the single sign-on guide, the build
guide, and short notes in `docs/getting-started.md`.

## Keeping up with upstream

Upstream changes are merged into this fork, not rebased, so the fork's history stays readable. Each merge needs
care with database migrations: if upstream adds its own migration 377, the fork's migration has to move first (see
the build guide).

## Licence

Scryer is licensed under the [GNU General Public License v3.0](LICENSE), and so is Tessera. The Scryer name and
logo are not covered by that licence; see [TRADEMARK.md](TRADEMARK.md).
