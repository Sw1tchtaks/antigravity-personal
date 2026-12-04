#!/usr/bin/env python3
"""Builds every icon of the app from one master picture.

Master: assets/icon-master.png - the arch "A" on the dark plate, 1024x1024
with the plate at 100..923 (the classic macOS layout).

Outputs (all committed, so neither CI nor a source build needs Xcode):
  macos/AppIcon.icon/            Icon Composer document, adaptive on macOS 26+:
                                 white arch on black in dark mode, inverted in
                                 light mode; clear and tinted from the system
  macos/Assets.car, AppIcon.icns compiled from it by actool (make_icons.sh)
  icon.ico                       Windows: the inverted (black) arch, no plate
  assets/icon_64.rgba            the window icon (Windows/Linux), the same

Needs Pillow and numpy:  python3 -m pip install pillow numpy
Run through tools/make_icons.sh, which also calls actool.
"""
import json
import os
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MASTER = os.path.join(ROOT, "assets", "icon-master.png")
PLATE = (100, 924)  # the plate's extent in the master, both axes

# Brightness bounds measured on the master: the plate never goes above 37 in
# any channel, the arch never below 129 outside its anti-aliased rim.
BG_MAX, FG_MIN = 35.0, 140.0


def glyph(master: Image.Image) -> Image.Image:
    """The arch alone, in its own colours, on transparency, at 1024x1024 with
    the plate's area stretched to the full canvas (Icon Composer's artboard is
    the whole icon shape)."""
    im = np.array(master.convert("RGBA")).astype(float)
    opaque = im[..., 3] > 250
    # Keep clear of the plate's rim: its edge highlight is as bright as the arch.
    inner = np.array(
        Image.fromarray((opaque * 255).astype("uint8")).filter(ImageFilter.MinFilter(41))
    ) > 0
    rgb = im[..., :3]
    bright = rgb.max(-1)
    alpha = np.clip((bright - BG_MAX) / (FG_MIN - BG_MAX), 0.0, 1.0) * inner
    # A dark sheen inside the arch reads as a hole by brightness alone: whatever
    # the outside cannot reach is part of the arch.
    solid = Image.fromarray(((alpha >= 0.5) * 255).astype("uint8")).copy()  # fromarray shares a read-only buffer
    ImageDraw.floodfill(solid, (0, 0), 128)
    hole = np.array(solid) == 0
    alpha[hole] = 1.0
    # Un-blend the rim from the plate so no dark fringe travels with it.
    plate = np.median(rgb[inner & (alpha == 0)], axis=0)
    safe = np.maximum(alpha, 1e-3)[..., None]
    colour = np.clip(plate + (rgb - plate) / safe, 0, 255)
    out = np.dstack([colour, alpha * 255]).astype("uint8")
    lo, hi = PLATE
    return Image.fromarray(out).crop((lo, lo, hi, hi)).resize((1024, 1024), Image.LANCZOS)


def silhouette(g: Image.Image) -> Image.Image:
    """The arch's alpha with no sheen: everything inside the outline fully
    opaque, only the outline itself keeps its anti-aliasing."""
    a = g.split()[3]
    outside = a.point(lambda v: 255 if v >= 128 else 0).copy()
    ImageDraw.floodfill(outside, (0, 0), 128)
    inside = outside.point(lambda v: 0 if v == 128 else 255).filter(ImageFilter.MinFilter(5))
    return Image.fromarray(np.maximum(np.array(a), np.array(inside)))


def painted(alpha: Image.Image, colour) -> Image.Image:
    out = Image.new("RGBA", alpha.size, colour + (0,))
    out.putalpha(alpha)
    return out


def fitted(g: Image.Image, size: int, margin: float, colour) -> Image.Image:
    """The arch in one flat colour, fitted into `size` with `margin` free on
    each side - a Windows icon has no plate around it."""
    a = silhouette(g)
    a = a.crop(a.getbbox())
    inner = int(round(size * (1 - 2 * margin)))
    scale = inner / max(a.size)
    w, h = max(1, round(a.size[0] * scale)), max(1, round(a.size[1] * scale))
    a = a.resize((w, h), Image.LANCZOS)
    out = Image.new("RGBA", (size, size), colour + (0,))
    out.paste(painted(a, colour), ((size - w) // 2, (size - h) // 2))
    return out


WHITE = (255, 255, 255)
BLACK = (0, 0, 0)
# What Windows and the macOS light appearance get: the white arch inverted.
INVERTED = BLACK


def icon_document(g: Image.Image) -> None:
    doc = os.path.join(ROOT, "macos", "AppIcon.icon")
    assets = os.path.join(doc, "Assets")
    os.makedirs(assets, exist_ok=True)
    for old in os.listdir(assets):
        os.remove(os.path.join(assets, old))
    a = silhouette(g)
    painted(a, WHITE).save(os.path.join(assets, "arch-white.png"))
    painted(a, INVERTED).save(os.path.join(assets, "arch-black.png"))
    spec = {
        # Light: the inverted arch, black on a white plate. Dark: the white
        # arch on a near-black plate. Tinted and clear show the white arch,
        # which the system tints or turns to glass. Measured with ictool
        # (Xcode 27.2): a layer's colour and image specializations are ignored
        # for "dark", while hiding a layer per appearance works - so there are
        # two layers and each appearance hides one. Only "dark" and "tinted"
        # parse as appearances; the clear renditions follow the unspecialized
        # value and the tinted one.
        "fill": {"solid": "extended-srgb:1.00000,1.00000,1.00000,1.00000"},
        "fill-specializations": [
            {"appearance": "dark",
             "value": {"solid": "extended-srgb:0.07000,0.07000,0.07500,1.00000"}}
        ],
        "groups": [
            {
                "layers": [
                    {
                        "image-name": "arch-white.png",
                        "name": "white",
                        "glass": True,
                        "hidden-specializations": [
                            {"value": True},
                            {"appearance": "dark", "value": False},
                            {"appearance": "tinted", "value": False},
                        ],
                    },
                    {
                        "image-name": "arch-black.png",
                        "name": "black",
                        "glass": True,
                        "hidden-specializations": [
                            {"appearance": "dark", "value": True},
                            {"appearance": "tinted", "value": True},
                        ],
                    },
                ],
                "shadow": {"kind": "neutral", "opacity": 0.3},
                "translucency": {"enabled": False, "value": 0.0},
                "specular": False,
            }
        ],
        "supported-platforms": {"squares": ["macOS"]},
    }
    with open(os.path.join(doc, "icon.json"), "w") as f:
        json.dump(spec, f, indent=2)
        f.write("\n")


def windows_icons(g: Image.Image) -> None:
    sizes = [16, 24, 32, 48, 64, 128, 256]
    # Small sizes get a thinner margin: a 16 px arch needs every pixel.
    big = fitted(g, 256, 0.04, INVERTED)
    frames = [fitted(g, s, 0.02 if s <= 32 else 0.04, INVERTED) for s in sizes]
    big.save(os.path.join(ROOT, "icon.ico"), sizes=[(s, s) for s in sizes],
             append_images=frames)
    win64 = fitted(g, 64, 0.04, INVERTED)
    with open(os.path.join(ROOT, "assets", "icon_64.rgba"), "wb") as f:
        f.write(win64.tobytes())


def main() -> int:
    master = Image.open(MASTER)
    if master.size != (1024, 1024):
        print("icon-master.png must be 1024x1024", file=sys.stderr)
        return 1
    g = glyph(master)
    icon_document(g)
    windows_icons(g)
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
