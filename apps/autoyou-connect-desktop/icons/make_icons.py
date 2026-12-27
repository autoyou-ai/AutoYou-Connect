"""Build the AutoYou Connect app icons from the AutoYou client logo.

The square `assets/logo-alt` tile is the client brand mark (see
`.llm/components/clients.md`). The Windows icon is the original `.ico`
byte for byte; the PNG and ICNS sizes are the same artwork scaled, never
redrawn. Run from anywhere:

    py -3 AutoYou-Connect/apps/autoyou-connect-desktop/icons/make_icons.py
"""
import shutil
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
ICO = REPO / "assets" / "logo-alt.ico"
PNG = REPO / "assets" / "logo-alt.png"
UI = HERE.parents[2] / "crates" / "autoyou-connect-app" / "ui"


def frame(size: int) -> Image.Image:
    """The .ico's own frame when it has this size, else the PNG scaled."""
    with Image.open(ICO) as ico:
        if (size, size) in ico.info.get("sizes", set()):
            ico.size = (size, size)
            return ico.convert("RGBA").copy()
    with Image.open(PNG) as png:
        return png.convert("RGBA").resize((size, size), Image.LANCZOS)


def installer_image(width: int, height: int, logo: int, top: int, background) -> Image.Image:
    """A 24-bit BMP-ready canvas with the logo centred horizontally.

    `background` is one RGB colour, or a (top, bottom) pair for a vertical
    gradient. NSIS needs plain RGB bitmaps, so the logo's alpha is flattened
    onto the background here.
    """
    if isinstance(background[0], int):
        background = (background, background)
    (r0, g0, b0), (r1, g1, b1) = background
    canvas = Image.new("RGB", (width, height))
    for y in range(height):
        t = y / max(height - 1, 1)
        row = (round(r0 + (r1 - r0) * t), round(g0 + (g1 - g0) * t), round(b0 + (b1 - b0) * t))
        canvas.paste(row, (0, y, width, y + 1))
    mark = frame(logo) if logo in (16, 32, 48, 64, 128, 256) else frame(256).resize((logo, logo), Image.LANCZOS)
    canvas.paste(mark, ((width - logo) // 2, top), mark)
    return canvas


shutil.copyfile(ICO, HERE / "icon.ico")
for name, size in [("32x32.png", 32), ("64x64.png", 64), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
    frame(size).save(HERE / name, optimize=True)
frame(512).save(HERE / "icon.icns")
frame(256).save(UI / "logo.png", optimize=True)
# Windows installer pages: the welcome/finish sidebar (164x314) uses the
# app's dark paper and surface tokens so the tile reads as it does in the
# app; the page header (150x57) sits on the installer's white header band.
installer_image(164, 314, 112, 56, ((0x1E, 0x1A, 0x47), (0x0C, 0x0A, 0x1F))).save(HERE / "installer-sidebar.bmp")
installer_image(150, 57, 45, 6, (0xFF, 0xFF, 0xFF)).save(HERE / "installer-header.bmp")
print("icons written from", ICO.relative_to(REPO), "and", PNG.relative_to(REPO))
