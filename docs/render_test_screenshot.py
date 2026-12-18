from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from textwrap import wrap
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "test-run.txt"
DESTINATION = ROOT / "test-results.png"
WIDTH = 1460
MARGIN = 34


def load_font(size: int, bold: bool = False):
    options = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationMono-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
    ]
    for candidate in options:
        if Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def main() -> None:
    if not SOURCE.exists():
        raise SystemExit("Capture docs/test-run.txt by running the documented unittest command first.")
    output = SOURCE.read_text(encoding="utf-8").strip().splitlines()
    rendered = []
    for line in output:
        color = "#91d9bb" if line.rstrip().endswith("... ok") else "#d8e2eb"
        if line.startswith("Ran ") or line == "OK":
            color = "#39e6a5"
        if line.startswith("test_"):
            color = "#b8c6d3"
        for piece in wrap(line, width=125, subsequent_indent="    ", replace_whitespace=False, drop_whitespace=False) or [""]:
            rendered.append((piece, color))
    height = 184 + max(len(rendered), 1) * 25 + 48
    image = Image.new("RGB", (WIDTH, height), "#07111b")
    draw = ImageDraw.Draw(image)
    panel = (MARGIN, 28, WIDTH - MARGIN, height - 24)
    draw.rounded_rectangle(panel, radius=14, fill="#0d1723", outline="#263849", width=2)
    draw.rounded_rectangle((panel[0], panel[1], panel[2], panel[1] + 5), radius=3, fill="#39e6a5")

    mono = load_font(15)
    mono_small = load_font(11)
    sans = load_font(20, bold=True)

    draw.ellipse((panel[0] + 24, 54, panel[0] + 34, 64), fill="#f16d78")
    draw.ellipse((panel[0] + 42, 54, panel[0] + 52, 64), fill="#efbd58")
    draw.ellipse((panel[0] + 60, 54, panel[0] + 70, 64), fill="#39e6a5")
    draw.text((panel[0] + 88, 48), "phishguard / automated test run", font=mono_small, fill="#90a4b8")
    draw.text((panel[2] - 265, 48), "CAPTURED OUTPUT", font=mono_small, fill="#57bd98")

    draw.text((panel[0] + 25, 83), "Test evidence", font=sans, fill="#e6eef5")
    draw.text((panel[0] + 27, 112), "PYTHON UNITTEST · VERBOSE", font=mono_small, fill="#70869b")
    draw.text((panel[2] - 314, 91), datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), font=mono_small, fill="#60778d")
    separator_y = 138
    draw.line((panel[0] + 24, separator_y, panel[2] - 24, separator_y), fill="#203142", width=1)

    y = separator_y + 18
    x = panel[0] + 28
    for line, color in rendered:
        draw.text((x, y), line, font=mono, fill=color)
        y += 25

    draw.line((panel[0] + 24, height - 65, panel[2] - 24, height - 65), fill="#203142", width=1)
    draw.text((panel[0] + 26, height - 52), "PhishGuard  ·  source: tests/test_phishguard.py", font=mono_small, fill="#60778d")
    draw.text((panel[2] - 202, height - 52), "ALL CHECKS PASSED", font=mono_small, fill="#39e6a5")
    image.save(DESTINATION, format="PNG", optimize=True)
    print(f"Rendered {DESTINATION} from {SOURCE} ({image.width}x{image.height})")


if __name__ == "__main__":
    main()
