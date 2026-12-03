# Building and Running This Fork

This repository is a fork of [Scryer](https://github.com/scryer-media/scryer)
that adds [single sign-on with OpenID Connect](single-sign-on.md); see
[FORK.md](../FORK.md). Official Scryer releases, installers and container
images do not contain it. Use this fork's container image, or build the
binary from this repository as described here.

The fork is based on Scryer 0.23.3. Apart from single sign-on, it behaves like
that release.

## Container image

CI publishes the fork's public build, named Tessera (see
[branding/README.md](../branding/README.md)), for amd64:

```bash
docker run -d --name tessera -p 8080:8080 -v /srv/tessera:/config \
  -e PUID=1000 -e PGID=1000 \
  -e SCRYER_PUBLIC_URL=https://tessera.example.com \
  ghcr.io/bloem-studios/tessera:main
```

It works like upstream's image: data in `/config`, owned by `PUID`/`PGID`.
Tags: `main` follows this repository's `main` branch, and `sha-<commit>` pins
one build. There are no versioned releases yet.

## Before you switch an existing install

Read this first if you already run Scryer.

- **Back up first.** Use **Settings → Backups**, or copy the data directory
  while Scryer is stopped.
- **There is no way back to an official build without that backup.** On its
  first start the fork adds database migration 377, which stores linked
  sign-in accounts. Official Scryer 0.23.x does not know that migration and
  refuses to start on a database that has it ("migrations newer than
  supported"). To go back, restore the backup you made before switching.
- **Upstream updates need care.** If a later official Scryer release adds its
  own migration 377, it will clash with the fork's, and Scryer refuses to
  start with "checksum mismatch for migrations". Do not merge such a release
  into the fork without first deciding how to move the fork's migration.

## Prerequisites

- Linux or macOS on x86-64 or arm64. The steps below use a POSIX shell.
- Rust through [rustup](https://rustup.rs). `rust-toolchain.toml` selects the
  exact toolchain (1.99.1) the first time you run `cargo`.
- Node.js 25 and npm, for the web interface.
- Python 3, [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
  2.x, `b3sum` and `zstd`, to fetch the built-in plugins.
- A C compiler and `cmake`, which some Rust dependencies build with.
- About 10 GB of free disk space for the build directory.

## Build

From the repository root:

```bash
# 1. Fetch the built-in indexer plugins. The script downloads the official,
#    signed plugin artifacts from scryer.media and verifies their signatures.
#    They are not in git, and the build fails without them.
python3 scripts/materialize-builtins.py --repo-root "$PWD"

# 2. Build the web interface.
(cd apps/scryer-web \
  && npm ci \
  && SCRYER_GRAPHQL_URL=/graphql \
     SCRYER_METADATA_GATEWAY_GRAPHQL_URL=https://smg.scryer.media/graphql \
     npm run build)

# 3. Build the server with the web interface embedded.
SCRYER_EMBED_UI_DIR="$PWD/apps/scryer-web/dist" \
  cargo build --release --locked -p scryer
```

The binary is `target/release/scryer`. It is self-contained: copy it to the
machine that runs Scryer.

The release profile uses full link-time optimization with one codegen unit.
The last step of the Rust build, linking the `scryer` binary, uses one CPU
core and can take 30 to 60 minutes. That is normal. Compiling the crates
before it uses all cores.

### Metadata registration secret

Official builds embed a registration secret for Scryer's metadata service
(`smg.scryer.media`). It is not public, so your build does not have it, and
Scryer logs "no SMG registration secret available" at start. Scryer then
talks to the metadata service without registering. How much the service
answers without registration is up to the Scryer project. If title search or
metadata look incomplete, this is the likely reason.

The rest of Scryer works the same without it: user sessions and stored
credentials use a key Scryer generates in its data directory instead.

## Run

Scryer takes its settings from the environment. A minimal start:

```bash
SCRYER_BIND=0.0.0.0:8080 \
SCRYER_PUBLIC_URL=https://scryer.example.com \
SCRYER_AUTH_ENABLED=true \
SCRYER_DISABLE_SELF_UPGRADE=true \
  ./scryer --data-dir /var/lib/scryer
```

- `--data-dir` holds the SQLite database and other state. On Linux it also
  holds `encryption.key`, which protects saved secrets such as the single
  sign-on client secret (macOS keeps that key in the Keychain). Back up the
  whole directory; without the key, saved secrets cannot be decrypted.
- `SCRYER_DISABLE_SELF_UPGRADE=true` turns off Scryer's built-in updater.
  It installs official Scryer releases, which would replace this fork and
  then refuse to start on its database.
- `SCRYER_PUBLIC_URL` is the address people use in the browser. Single
  sign-on needs it to build its redirect URI.
- When Scryer listens on an address other than localhost, it asks for a
  one-time setup code on the first visit. The code is in Scryer's log, on a
  line that starts with "Scryer one-time setup code".

### As a systemd service

```ini
[Unit]
Description=Scryer
After=network-online.target
Wants=network-online.target

[Service]
User=scryer
Group=scryer
EnvironmentFile=/etc/scryer/scryer.env
ExecStart=/opt/scryer/scryer --data-dir /var/lib/scryer
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Put the environment variables from the example above in
`/etc/scryer/scryer.env`, one `NAME=value` per line, and give the `scryer`
user ownership of `/var/lib/scryer`.

### Behind a reverse proxy

Terminate HTTPS at the proxy and forward to Scryer's HTTP port.

- Set `SCRYER_PUBLIC_URL` to the `https://` address. Scryer then marks its
  single sign-on cookie `Secure`. It also does so when the proxy sends
  `X-Forwarded-Proto: https` or a `Forwarded` header with `proto=https`.
- Set `SCRYER_RATE_LIMIT_TRUSTED_PROXY_IPS` to the proxy's address, separated
  by commas if there are several. Without it, Scryer sees every request as
  coming from the proxy, and one person's failed logins can rate-limit
  everyone.
- Scryer's health endpoint for the proxy is `/health/ready`.

## Upgrade

Build the new version, stop Scryer, replace the binary, and start it again.
Keep the old binary until the new one is running. Migrations run on start and
only go forward, so to undo an upgrade that changed the database, restore a
backup taken before it.

## Sharing builds

The code is licensed under the [GPL-3.0](../LICENSE). If you give a build to
someone else, also give them access to the source it was built from, for
example a link to this repository at the commit you built.

The Scryer name and logo are trademarks of the Scryer project and are not
covered by the GPL; see [TRADEMARK.md](../TRADEMARK.md). Building and running
this fork for yourself or your organization needs no permission. Publishing
modified builds, packages or container images under the Scryer name or logo
does. Point people to this repository and let them build it, or ask the
Scryer project.
