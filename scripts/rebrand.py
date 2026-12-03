#!/usr/bin/env python3
"""Rebrand a checkout for a public build under another name.

Scryer's name and logo are the Scryer project's trademarks (TRADEMARK.md):
a distributed fork must use its own. The code keeps Scryer's names so that
upstream merges stay clean; CI runs this on a throwaway checkout right before
it builds the image. See branding/README.md.

  python3 scripts/rebrand.py --name Tessera --assets branding/tessera/public

What it changes, in the working tree:
- the brand files in apps/scryer-web/public, replaced by the files in --assets
  (same file names);
- the product name "Scryer" in the web interface: every locale, the page
  sources (tests excluded), index.html and the web app manifest;
- a few server strings people see: the test notification, and the title the
  built-in Newznab/Torznab feed reports to other apps.

The System page's version line and the page description add "based on
Scryer". It leaves alone truthful references to upstream: the Jellyfin plugin, the
plugin catalog format and Scryer Media's services and package names. It fails
when an expected file or string is missing, so an upstream change cannot
silently leave the old name in place.
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "apps" / "scryer-web"

# "Scryer" as a word on its own, with ASCII boundaries so that it also matches
# next to CJK text ("Scryerは").
WORD = re.compile(r"(?<![A-Za-z0-9_])Scryer(?![A-Za-z0-9_])")

# Phrases that name upstream things and stay as they are.
KEEP = [
    "Jellyfin Scryer plugin",
    "ScryerMedia.Scryer",
    "Scryer plugin catalog",
    "Scryer Media",
]

# Server strings: (file, old, new-with-{name}). Each must occur.
SERVER = [
    ("crates/scryer-application/src/notifications/notifications.rs",
     'summary_title: "Scryer Test Notification".to_string(),',
     'summary_title: "{name} Test Notification".to_string(),'),
    ("crates/scryer-application/src/notifications/notifications.rs",
     'summary_message: "This is a test notification from Scryer.".to_string(),',
     'summary_message: "This is a test notification from {name}.".to_string(),'),
    ("crates/scryer-infrastructure-acquisition/src/indexers/nab_caps.rs",
     '.with_attribute(("title", "Scryer"))',
     '.with_attribute(("title", "{name}"))'),
    ("crates/scryer-infrastructure-acquisition/src/indexers/nab_feed.rs",
     'element(&mut writer, "title", "Scryer")?;',
     'element(&mut writer, "title", "{name}")?;'),
]

# The version line on the System page: say what it is based on.
SYSTEM_VERSION = ("apps/scryer-web/components/views/system-view.tsx",
                  '{scryerVersion ? `Scryer v${scryerVersion}` : "\\u00a0"}',
                  '{scryerVersion ? `{name} v${scryerVersion} · based on Scryer` : "\\u00a0"}')

# index.html: say what it is based on.
HTML_DESCRIPTION = ("Scryer media automation web UI", "{name} media automation web UI, based on Scryer")


def replace_name(text: str, name: str) -> str:
    holders = {}
    for index, phrase in enumerate(KEEP):
        holder = f"\x00KEEP{index}\x00"
        holders[holder] = phrase
        text = text.replace(phrase, holder)
    text = WORD.sub(name, text)
    for holder, phrase in holders.items():
        text = text.replace(holder, phrase)
    return text


def web_sources() -> list[Path]:
    files = sorted((WEB / "lib" / "i18n" / "locales").glob("*.ts"))
    for folder in ("components", "src", "lib"):
        for path in sorted((WEB / folder).rglob("*")):
            if path.suffix not in (".ts", ".tsx") or ".test." in path.name:
                continue
            if "locales" in path.parts:
                continue
            files.append(path)
    files += [WEB / "index.html", WEB / "public" / "manifest.json"]
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", required=True, help="the public product name, such as Tessera")
    parser.add_argument("--assets", required=True, type=Path, help="folder of replacement brand files")
    args = parser.parse_args()
    name = args.name
    if not re.fullmatch(r"[A-Z][A-Za-z0-9 ]{1,30}", name) or WORD.search(name):
        print(f"unusable name: {name!r}", file=sys.stderr)
        return 2

    assets = args.assets if args.assets.is_absolute() else ROOT / args.assets
    copied = 0
    for source in sorted(assets.iterdir()):
        target = WEB / "public" / source.name
        if not target.exists():
            print(f"no brand file to replace: {target.relative_to(ROOT)}", file=sys.stderr)
            return 1
        shutil.copyfile(source, target)
        copied += 1

    html = WEB / "index.html"
    text = html.read_text()
    if HTML_DESCRIPTION[0] not in text:
        print("index.html description changed upstream; update scripts/rebrand.py", file=sys.stderr)
        return 1
    html.write_text(text.replace(HTML_DESCRIPTION[0], HTML_DESCRIPTION[1].format(name=name)))

    relative, old, new = SYSTEM_VERSION
    path = ROOT / relative
    text = path.read_text()
    if text.count(old) != 1:
        print(f"{relative}: expected one {old!r}; update scripts/rebrand.py", file=sys.stderr)
        return 1
    path.write_text(text.replace(old, new.replace("{name}", name)))

    changed_files = 0
    changed_words = 0
    for path in web_sources():
        text = path.read_text()
        # Protect the "based on Scryer" note written above.
        text = text.replace("based on Scryer", "\x00BASED\x00")
        count = len(WORD.findall(text))
        if count:
            text = replace_name(text, name)
            changed_files += 1
            changed_words += count
        path.write_text(text.replace("\x00BASED\x00", "based on Scryer"))

    for relative, old, new in SERVER:
        path = ROOT / relative
        text = path.read_text()
        if text.count(old) != 1:
            print(f"{relative}: expected one {old!r}; update scripts/rebrand.py", file=sys.stderr)
            return 1
        path.write_text(text.replace(old, new.format(name=name)))

    left = [str(p.relative_to(ROOT)) for p in web_sources()
            if any(WORD.search(line) and not any(k in line for k in KEEP) and "based on Scryer" not in line
                   for line in p.read_text().splitlines())]
    if left:
        print("the name is still in: " + ", ".join(left[:10]), file=sys.stderr)
        return 1
    print(f"rebranded as {name}: {copied} brand files, {changed_words} names in {changed_files} web files, "
          f"{len(SERVER)} server strings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
