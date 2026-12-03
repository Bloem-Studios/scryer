<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/tessera/public/scryer-lockup-light.webp" />
    <img src="branding/tessera/public/scryer-lockup-dark.webp" alt="Tessera" width="221" />
  </picture>
</p>

# Tessera

Tessera is a self-hosted media manager for movies, series and anime, with single sign-on through OpenID Connect
providers such as Authentik.

> **Tessera is a fork of [Scryer](https://github.com/scryer-media/scryer), made by the
> [Scryer project](https://www.scryer.media).** Almost all of Tessera is their work. Tessera adds
> [single sign-on](docs/single-sign-on.md) and has its own name and logo, because the Scryer name and logo belong to
> the Scryer project ([TRADEMARK.md](TRADEMARK.md)). Tessera is not made, endorsed or supported by the Scryer
> project, so please do not report Tessera problems to them; open an
> [issue here](https://github.com/Bloem-Studios/tessera/issues) instead. What the fork changes: [FORK.md](FORK.md).

## Thank you, Scryer

Thank you to the Scryer maintainers and contributors. Everything Tessera does beyond signing in comes from Scryer:
the monitoring, searching and importing, the anime handling, the plugin system, the interface and its fourteen
languages. If you find Tessera useful, please support the people who made it possible:
[donate to Scryer](https://www.scryer.media/scryer/donate/) or
[sponsor it on Open Collective](https://opencollective.com/scryer-media/projects/scryer).

## What it does

From Scryer, Tessera:

- monitors libraries and tracked titles;
- searches for releases through indexers;
- evaluates releases against quality and rules policies;
- coordinates downloads and imports;
- organizes your files for media servers (Jellyfin, Plex, Emby);
- manages subtitles: finds missing ones and aligns their timing when needed;
- speaks fourteen languages, in the interface and in metadata where available;
- helps you discover new media based on trends and what you already have;
- understands anime: several anime data sources (AniDB, AniList, MyAnimeList and more), anime season and episode
  numbering, episode and multi-season packs, and filler or canon episodes.

It is one compiled binary with an embedded web interface, a GraphQL API, SQLite or PostgreSQL storage, and a plugin
runtime for indexers, download clients, subtitle providers and notifications.

Tessera adds:

- **Single sign-on with OpenID Connect**, next to password and passkey login: sign in through Authentik, Keycloak,
  Authelia, Pocket ID or another provider, create users on first sign-in, limit sign-in to groups and make a group's
  members administrators. See [docs/single-sign-on.md](docs/single-sign-on.md).

## Run it

With Docker (amd64):

```bash
docker run -d --name tessera -p 8080:8080 -v /srv/tessera:/config \
  -e PUID=1000 -e PGID=1000 \
  -e SCRYER_PUBLIC_URL=https://tessera.example.com \
  ghcr.io/bloem-studios/tessera:main
```

Or build it from source: [docs/building-from-source.md](docs/building-from-source.md). Settings still use Scryer's
names (`SCRYER_*` variables, the `scryer` binary), so Scryer's own documentation applies to them.

**Moving from Scryer?** Back up first. Tessera adds a database table that official Scryer builds do not know, so an
official build will not start on the database afterwards without that backup
([details](docs/building-from-source.md#before-you-switch-an-existing-install)).

## For coding agents

If you are an AI agent helping someone set up, configure or troubleshoot Tessera, start with the skills in
[skills/](skills/), which come from Scryer and apply unchanged. Read [skills/scryer-connect/SKILL.md](skills/scryer-connect/SKILL.md)
first; it explains how to reach a running instance with an API key. The server also has an MCP endpoint at
`POST <url>/mcp`, authenticated with the same key.

## Development

The code keeps Scryer's names (crates, binary, settings) so that Scryer's updates merge cleanly. Public builds are
renamed at build time by `scripts/rebrand.py` ([branding/README.md](branding/README.md)). Scryer's
[contributing guide](CONTRIBUTING.md) and [architecture notes](ARCHITECTURE.md) apply.

## Licence

Tessera is free software under the [GNU General Public License v3.0](LICENSE), like Scryer. The Scryer name and logo
are trademarks of the Scryer project and are not covered by that licence ([TRADEMARK.md](TRADEMARK.md)).
