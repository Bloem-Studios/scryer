# The public build: Tessera

The source in this repository stays Scryer, so that upstream changes merge
cleanly. Builds that are published for other people carry another name,
**Tessera**, because the Scryer name and logo are the Scryer project's
trademarks. A distributed fork must use its own (see
[TRADEMARK.md](../TRADEMARK.md)). Tessera is based on Scryer and is not an
official Scryer build.

## How a Tessera build is made

`scripts/rebrand.py` rewrites a throwaway checkout right before the build:

```bash
python3 scripts/rebrand.py --name Tessera --assets branding/tessera/public
```

It:

- replaces the brand files in `apps/scryer-web/public` (logo, icons,
  favicon, sidebar lockups and the loading mark) with the files in
  `branding/tessera/public`, which keep the same file names;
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

The CI workflow `.forgejo/workflows/build.yml` runs the script after it has
built and pushed the private Scryer image, rebuilds, starts the result and
checks that its page title is Tessera, then pushes the public image
`ghcr.io/bloem-studios/tessera`.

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
`branding/tessera/public`, keeping their names and sizes.

## Source for the public image

The image is GPL-3.0 software. Its `org.opencontainers.image.source` label
points at the public repository (github.com/Bloem-Studios/scryer), and `org.opencontainers.image.revision` at
the exact commit it was built from, which is also pushed there.
