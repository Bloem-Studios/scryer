#!/usr/bin/env python3
"""Draw the Tessera brand files: a mosaic of four tiles, and the name.

Tessera is the name of this fork's public build (see branding/README.md).
The files keep the names of the Scryer brand files they replace in
apps/scryer-web/public, so scripts/rebrand.py can copy them over without
code changes.

Run from anywhere; needs Pillow with WebP support and a bold sans-serif font
(Lato Bold, else DejaVu Sans Bold). Output: branding/tessera/public/.
"""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent / "public"

# Tile colours, clockwise from the top left. One tile sits slightly apart, as
# a mosaic piece being set.
TILES = ["#14B8A6", "#0EA5E9", "#F59E0B", "#F97316"]
TEXT_ON_DARK = "#E5E7EB"
TEXT_ON_LIGHT = "#1F2937"
FONTS = [
    "/usr/share/fonts/truetype/lato/Lato-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]


def tile_boxes(size: float, lift: float = 1.0):
    """The four tiles in a size x size square, as (x0, y0, x1, y1, colour).

    `lift` scales the gap of the fourth (bottom-right) tile: 1 is its resting
    place a little out of the grid.
    """
    pad = size * 0.08
    gap = size * 0.06
    cell = (size - 2 * pad - gap) / 2
    boxes = []
    for index, colour in enumerate(TILES):
        col = index % 2 if index < 2 else 1 - index % 2
        row = 0 if index < 2 else 1
        x0 = pad + col * (cell + gap)
        y0 = pad + row * (cell + gap)
        if index == 2:  # bottom right: offset out of the grid
            x0 += size * 0.03 * lift
            y0 += size * 0.03 * lift
        boxes.append((x0, y0, x0 + cell * (0.94 if index == 2 else 1), y0 + cell * (0.94 if index == 2 else 1), colour))
    return boxes


def svg_icon(size: int = 512) -> str:
    radius = size * 0.07
    rects = "\n".join(
        f'  <rect x="{x0:.1f}" y="{y0:.1f}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="{radius:.1f}" fill="{c}"/>'
        for x0, y0, x1, y1, c in tile_boxes(size)
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" role="img" aria-label="Tessera">\n'
        f"{rects}\n</svg>\n"
    )


def svg_wordmark(text_colour: str, with_icon: bool = True) -> str:
    icon = ""
    text_x = 0
    if with_icon:
        rects = "\n".join(
            f'    <rect x="{x0:.1f}" y="{y0:.1f}" width="{x1 - x0:.1f}" height="{y1 - y0:.1f}" rx="{400 * 0.07:.1f}" fill="{c}"/>'
            for x0, y0, x1, y1, c in tile_boxes(400)
        )
        icon = f"  <g>\n{rects}\n  </g>\n"
        text_x = 440
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 400" role="img" aria-label="Tessera">\n'
        f"{icon}"
        f'  <text x="{text_x}" y="262" font-family="Lato, Inter, Roboto, Arial, sans-serif" font-weight="700" '
        f'font-size="180" letter-spacing="12" fill="{text_colour}">TESSERA</text>\n'
        "</svg>\n"
    )


def font(size: int) -> ImageFont.FreeTypeFont:
    for path in FONTS:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    raise SystemExit("no bold font found; install fonts-lato or fonts-dejavu")


def raster_icon(size: int, lift: float = 1.0, scale: int = 4) -> Image.Image:
    big = size * scale
    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    for x0, y0, x1, y1, colour in tile_boxes(big, lift):
        draw.rounded_rectangle((x0, y0, x1, y1), radius=big * 0.07, fill=colour)
    return image.resize((size, size), Image.LANCZOS)


def lockup(text_colour: str, width: int = 221, height: int = 101, scale: int = 4) -> Image.Image:
    image = Image.new("RGBA", (width * scale, height * scale), (0, 0, 0, 0))
    icon_size = int(height * 0.74) * scale
    icon = raster_icon(icon_size // scale, scale=scale).resize((icon_size, icon_size), Image.LANCZOS)
    top = (height * scale - icon_size) // 2
    image.alpha_composite(icon, (int(4 * scale), top))
    draw = ImageDraw.Draw(image)
    text = "TESSERA"
    left = 4 * scale + icon_size + 8 * scale
    room = width * scale - left - 4 * scale
    size = 40 * scale
    while size > 8 and draw.textlength(text, font=font(size)) + 2 * scale * (len(text) - 1) > room:
        size -= scale
    f = font(size)
    x = left
    ascent, descent = f.getmetrics()
    y = (height * scale - (ascent + descent)) // 2 + descent // 3
    for letter in text:
        draw.text((x, y), letter, font=f, fill=text_colour)
        x += draw.textlength(letter, font=f) + 2 * scale
    return image.resize((width, height), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "scryer-logo.svg").write_text(svg_icon())
    (OUT / "scryer-wordmark.svg").write_text(svg_wordmark(TEXT_ON_DARK))
    (OUT / "scryer-wordmark-simple.svg").write_text(svg_wordmark(TEXT_ON_DARK, with_icon=False))

    for size, name in [(512, "scryer-icon-512.png"), (192, "scryer-icon-192.png"), (180, "apple-touch-icon.png"),
                       (32, "favicon-32x32.png"), (16, "favicon-16x16.png")]:
        raster_icon(size).save(OUT / name, optimize=True)
    raster_icon(256).save(OUT / "favicon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)])

    # Light text for the dark theme, dark text for the light theme (the
    # sidebar picks "lockup-light" on dark backgrounds).
    lockup(TEXT_ON_DARK).save(OUT / "scryer-lockup-light.webp", lossless=True)
    lockup(TEXT_ON_LIGHT).save(OUT / "scryer-lockup-dark.webp", lossless=True)

    # Loading mark, 163 x 160 like the original: the loose tile settles into
    # place and lifts out again.
    frames = []
    for step in range(16):
        lift = 0.5 + 1.5 * (0.5 - 0.5 * math.cos(2 * math.pi * step / 16))
        canvas = Image.new("RGBA", (163, 160), (0, 0, 0, 0))
        canvas.alpha_composite(raster_icon(150, lift=lift), (6, 5))
        frames.append(canvas)
    frames[0].save(OUT / "scryer-loading.webp", save_all=True, append_images=frames[1:], duration=70, loop=0,
                   lossless=True)
    still = Image.new("RGBA", (163, 160), (0, 0, 0, 0))
    still.alpha_composite(raster_icon(150), (6, 5))
    still.save(OUT / "scryer-loading-still.webp", lossless=True)
    print("wrote", sorted(p.name for p in OUT.iterdir()))


if __name__ == "__main__":
    main()
