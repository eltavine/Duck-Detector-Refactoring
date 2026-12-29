#!/usr/bin/env python3
"""Crop the Play Store artwork to an n=3 superellipse for the READMEs. Requires Pillow."""

from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "app/src/main/ic_launcher-playstore.png"
OUTPUT = ROOT / "docs/assets/duckdetector-logo.png"


def superellipse_mask(size: int) -> Image.Image:
    # Sample |x|³ + |y|³ ≤ 1 at 16× resolution, then average coverage along the edge.
    side = size * 16
    radius = side / 2
    mask = Image.new("L", (side, side))
    draw = ImageDraw.Draw(mask)
    for row in range(side):
        y = abs(row + 0.5 - radius) / radius
        x = (1 - y**3) ** (1 / 3)
        inset = round(radius * (1 - x))
        draw.line((inset, row, side - 1 - inset, row), fill=255)
    return mask.resize((size, size), Image.Resampling.BOX)


def main() -> None:
    with Image.open(SOURCE) as source:
        if source.width != source.height:
            raise ValueError("Expected square Play Store artwork")
        logo = source.convert("RGBA")
    logo.putalpha(ImageChops.multiply(logo.getchannel("A"), superellipse_mask(logo.width)))
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    logo.save(OUTPUT, optimize=True)


if __name__ == "__main__":
    main()
