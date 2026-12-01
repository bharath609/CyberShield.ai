"""Generate the CyberShield AI application icon.

Run with Pillow available::

    python scripts/make_icon.py

Writes ``assets/cybershield.ico`` (multi-resolution) and
``assets/cybershield.png``. The icon matches the console palette: a burgundy
rounded tile with a cream shield and a burgundy check mark.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
CANVAS = 1024

BURGUNDY_TOP = (140, 47, 61)
BURGUNDY_BOTTOM = (105, 32, 44)
CREAM = (247, 241, 231)
CREAM_SHADE = (228, 216, 199)


def _quadratic(p0, p1, p2, steps: int = 64):
    points = []
    for index in range(steps + 1):
        t = index / steps
        inv = 1 - t
        x = inv * inv * p0[0] + 2 * inv * t * p1[0] + t * t * p2[0]
        y = inv * inv * p0[1] + 2 * inv * t * p1[1] + t * t * p2[1]
        points.append((x, y))
    return points


def _shield_points():
    cx, top, bottom = CANVAS / 2, 232, 818
    left, right = 244, 780
    outline = [(left + 34, top)]
    outline += _quadratic((left + 34, top), (left, top), (left, top + 54), 16)
    outline += [(left, top + 54)]
    outline += _quadratic((left, top + 54), (left, top + 300), (cx, bottom), 96)
    outline += _quadratic((cx, bottom), (right, top + 300), (right, top + 54), 96)
    outline += [(right, top + 54)]
    outline += _quadratic((right, top + 54), (right, top), (right - 34, top), 16)
    outline += [(right - 34, top)]
    outline += [(left + 34, top)]
    return outline


def build_icon() -> Image.Image:
    # Full-bleed artwork; the rounded tile mask is applied at the end so the
    # shield shadow and highlight never spill outside the tile.
    canvas = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))

    gradient = Image.new("RGB", (1, CANVAS))
    for y in range(CANVAS):
        t = y / (CANVAS - 1)
        gradient.putpixel(
            (0, y),
            tuple(round(a + (b - a) * t) for a, b in zip(BURGUNDY_TOP, BURGUNDY_BOTTOM)),
        )
    gradient = gradient.resize((CANVAS, CANVAS)).convert("RGBA")
    canvas.alpha_composite(gradient)

    # Soft highlight in the upper-left for depth.
    glow = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse([-260, -360, 760, 520], fill=(255, 255, 255, 26))
    glow = glow.filter(ImageFilter.GaussianBlur(48))
    canvas.alpha_composite(glow)

    shield = _shield_points()

    # Drop shadow beneath the shield.
    shadow = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).polygon(
        [(x, y + 22) for x, y in shield], fill=(0, 0, 0, 90)
    )
    shadow = shadow.filter(ImageFilter.GaussianBlur(26))
    canvas.alpha_composite(shadow)

    draw = ImageDraw.Draw(canvas)
    draw.polygon(shield, fill=CREAM)
    draw.line(shield, fill=CREAM_SHADE, width=6, joint="curve")

    # Check mark: verification without any aggressive iconography.
    check = [(386, 520), (474, 606), (640, 414)]
    draw.line(check, fill=BURGUNDY_TOP, width=52, joint="curve")
    for point in check:
        radius = 26
        draw.ellipse(
            [point[0] - radius, point[1] - radius, point[0] + radius, point[1] + radius],
            fill=BURGUNDY_TOP,
        )

    tile_mask = Image.new("L", (CANVAS, CANVAS), 0)
    ImageDraw.Draw(tile_mask).rounded_rectangle(
        [0, 0, CANVAS - 1, CANVAS - 1], radius=208, fill=255
    )
    clipped = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    clipped.paste(canvas, (0, 0), tile_mask)
    return clipped


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    icon = build_icon()

    png = icon.resize((512, 512), Image.LANCZOS)
    png.save(ASSETS / "cybershield.png")

    ico = icon.resize((256, 256), Image.LANCZOS)
    ico.save(
        ASSETS / "cybershield.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    print(f"wrote {ASSETS / 'cybershield.ico'}")
    print(f"wrote {ASSETS / 'cybershield.png'}")


if __name__ == "__main__":
    main()
