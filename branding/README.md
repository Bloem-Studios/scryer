# Tessera's name and logo

This project is Tessera, a fork of Scryer. The Scryer name and logo are the
Scryer project's trademarks, and a distributed fork must use its own (see
[TRADEMARK.md](../TRADEMARK.md)). Tessera is based on Scryer and is not an
official Scryer build.

What is already Tessera in the source: the repository, the README and docs,
and the logo files in `apps/scryer-web/public` (they keep Scryer's file names,
so no code had to change). What stays Scryer in the source, so that Scryer's
updates merge cleanly and existing setups keep working: the code's names
(crates, the `scryer` binary, `SCRYER_*` settings) and the interface text,
which is renamed at build time.

## How a Tessera build is made

`scripts/rebrand.py` rewrites a throwaway checkout right before the build:

```bash
python3 scripts/rebrand.py --name Tessera --assets branding/tessera/public
```

It:

- copies the files in `branding/tessera/public` over the logo files in
  `apps/scryer-web/public` (logo, icons, favicon, sidebar lockups and the
  loading mark). They are already Tessera's in the source; this puts them back
  if an upstream merge brings Scryer's files;
- replaces the name "Scryer" in the web interface: every locale, the page
  sources (tests excluded), `index.html` and the web app manifest. The page
  description and the version line on the System page say "based on
  Scryer";
- changes a few server strings people see: the test notification, and the
  title the built-in Newznab/Torznab feed reports to other apps.

It keeps truthful references to upstream: the Jellyfin Scryer plugin, the
Scryer plugin catalog format, and Scryer Media's package names. It stops with
an error when a file or string it expects is missing, so an upstream change
cannot silently leave the old name in.

What still says Scryer: the server's log lines, `scryer --version`, the
binary and environment variable names (`SCRYER_*`), and the URLs of the brand
files. These are not the product's identity on screen; renaming them would
break configuration and upstream compatibility.

The CI workflow `.forgejo/workflows/build.yml` runs the script before it
builds, starts the image and checks that its page title is Tessera, then
pushes `ghcr.io/bloem-studios/tessera`.

## The logo

The Tessera mark is four mosaic tiles in teal, blue, amber and orange, one of
them slightly out of line. `branding/tessera/make_assets.py` draws every file
in `branding/tessera/public` from that one definition (Pillow, and the Lato
Bold font for the name). To change the mark, edit the script and run it
again:

```bash
python3 branding/tessera/make_assets.py
```

To use a designed logo instead, replace the files in
`branding/tessera/public`, keeping their names and sizes, and copy them to
`apps/scryer-web/public`.

## Source for the public image

The image is GPL-3.0 software. Its `org.opencontainers.image.source` label
points at the public repository, github.com/Bloem-Studios/tessera, and
`org.opencontainers.image.revision` at the exact commit it was built from.
