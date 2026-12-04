#!/usr/bin/env python3
"""Builds every icon of the app from one master picture.

Master: assets/icon-master.png - the arch "A" on the dark plate, 1024x1024
with the plate at 100..923 (the classic macOS layout).

Outputs (all committed, so neither CI nor a source build needs Xcode):
  macos/AppIcon.icon/            Icon Composer document, adaptive on macOS 26+:
                                 white arch on black in dark mode, inverted in
                                 light mode; clear and tinted from the system
  macos/Assets.car, AppIcon.icns compiled from it by actool (make_icons.sh)
  icon.ico                       Windows: black arch on a white plate (the
                                 macOS light icon, flat)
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


def plated(g: Image.Image, size: int, plate, arch, rim) -> Image.Image:
    """The macOS light icon flattened for Windows: the arch on a rounded
    square plate, in the same proportions the plate has on a Mac. `rim` is a
    hairline round the plate so a white one does not vanish on a white
    Explorer window. Drawn at 4x and scaled down for clean corners."""
    k = 4
    big = size * k
    margin = 0 if size <= 24 else round(big * 0.04)
    side = big - 2 * margin
    radius = round(side * 0.225)
    line = max(k, round(big / 128))
    out = Image.new("RGBA", (big, big), plate + (0,))
    d = ImageDraw.Draw(out)
    box = (margin, margin, margin + side - 1, margin + side - 1)
    d.rounded_rectangle(box, radius, fill=rim + (255,))
    d.rounded_rectangle((box[0] + line, box[1] + line, box[2] - line, box[3] - line),
                        max(0, radius - line), fill=plate + (255,))
    a = silhouette(g).resize((side, side), Image.LANCZOS)
    layer = Image.new("RGBA", (big, big), arch + (0,))
    layer.paste(painted(a, arch), (margin, margin))
    out.alpha_composite(layer)
    return out.resize((size, size), Image.LANCZOS)


WHITE = (255, 255, 255)
BLACK = (0, 0, 0)
# What Windows and the macOS light appearance get: the white arch inverted.
INVERTED = BLACK
RIM = (208, 208, 208)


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
    # The macOS light icon, inverted from the dark one: black arch, white plate.
    sizes = [16, 24, 32, 48, 64, 128, 256]
    frames = [plated(g, s, WHITE, INVERTED, RIM) for s in sizes]
    frames[-1].save(os.path.join(ROOT, "icon.ico"), sizes=[(s, s) for s in sizes],
                    append_images=frames[:-1])
    win64 = plated(g, 64, WHITE, INVERTED, RIM)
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
