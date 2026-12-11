"""Programmatically generate the multi-resolution Windows .ico badge icon.

Uses the Deep Sonar-Slate & Phosphor Lime-Orange studio palette:
- Deep Sonar-Slate Canvas: #0B1315
- Elevated Panel Surface:  #132024
- Radar Grid / Border:     #1F3338
- Phosphor Lime Accent:    #84CC16
- Signal Orange Accent:    #F97316
- Sonar Cyan Accent:       #38BDF8
"""

from __future__ import annotations

import math
from pathlib import Path
from PIL import Image, ImageDraw

BG_DARK = (11, 19, 21, 255)        # #0B1315
SURFACE = (19, 32, 36, 255)        # #132024
GRID = (31, 51, 56, 255)           # #1F3338
LIME = (132, 204, 22, 255)         # #84CC16
LIME_GLOW = (132, 204, 22, 72)
ORANGE = (249, 115, 22, 255)       # #F97316
CYAN = (56, 189, 248, 255)         # #38BDF8
WHITE = (241, 245, 249, 255)       # #F1F5F9


def render_icon_frame(size: int = 256) -> Image.Image:
    """Render a crisp supersampled radar-sweep & packet-node icon at `size`."""
    scale = 4
    canvas_size = size * scale
    img = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img, "RGBA")

    margin = int(canvas_size * 0.05)
    radius = int(canvas_size * 0.22)
    outer_box = [margin, margin, canvas_size - margin, canvas_size - margin]

    # Rounded square badge background
    draw.rounded_rectangle(outer_box, radius=radius, fill=BG_DARK, outline=GRID, width=max(2, int(canvas_size * 0.025)))

    cx = canvas_size / 2.0
    cy = canvas_size / 2.0
    max_r = canvas_size * 0.37

    # Subtle inner radar surface disc
    draw.ellipse(
        [cx - max_r, cy - max_r, cx + max_r, cy + max_r],
        fill=SURFACE,
        outline=GRID,
        width=max(2, int(canvas_size * 0.015)),
    )

    # Radar sweep wedge (Phosphor Lime translucent cone)
    draw.pieslice(
        [cx - max_r, cy - max_r, cx + max_r, cy + max_r],
        start=-58,
        end=8,
        fill=LIME_GLOW,
    )

    # Concentric radar rings
    ring_width = max(1, int(canvas_size * 0.012))
    for frac in (0.35, 0.68, 1.0):
        r = max_r * frac
        draw.ellipse(
            [cx - r, cy - r, cx + r, cy + r],
            outline=GRID,
            width=ring_width,
        )

    # Crosshair axes
    axis_w = max(1, int(canvas_size * 0.01))
    draw.line([cx - max_r, cy, cx + max_r, cy], fill=GRID, width=axis_w)
    draw.line([cx, cy - max_r, cx, cy + max_r], fill=GRID, width=axis_w)

    # Active radar sweep arm (Phosphor Lime)
    sweep_angle = math.radians(-52)
    sx = cx + max_r * math.cos(sweep_angle)
    sy = cy + max_r * math.sin(sweep_angle)
    draw.line([cx, cy, sx, sy], fill=LIME, width=max(2, int(canvas_size * 0.026)))

    # Packet-node network edges & blips
    nodes = [
        (cx + max_r * 0.48, cy - max_r * 0.44, LIME, 0.060),
        (cx - max_r * 0.50, cy + max_r * 0.34, CYAN, 0.052),
        (cx + max_r * 0.36, cy + max_r * 0.50, ORANGE, 0.062),
    ]

    link_w = max(1, int(canvas_size * 0.016))
    for nx, ny, color, _ in nodes:
        draw.line([cx, cy, nx, ny], fill=(color[0], color[1], color[2], 150), width=link_w)

    for nx, ny, color, frac in nodes:
        nr = canvas_size * frac
        halo = nr * 1.45
        draw.ellipse([nx - halo, ny - halo, nx + halo, ny + halo], fill=(color[0], color[1], color[2], 70))
        draw.ellipse([nx - nr, ny - nr, nx + nr, ny + nr], fill=color, outline=BG_DARK, width=max(1, int(canvas_size * 0.012)))

    # Central sonar hub
    hub_r = canvas_size * 0.068
    draw.ellipse([cx - hub_r, cy - hub_r, cx + hub_r, cy + hub_r], fill=LIME, outline=WHITE, width=max(1, int(canvas_size * 0.012)))

    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_app_icon(output_path: Path | None = None) -> Path:
    """Generate multi-resolution `assets/app_icon.ico` and return its path."""
    if output_path is None:
        project_root = Path(__file__).resolve().parent.parent
        output_path = project_root / "assets" / "app_icon.ico"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    sizes = [16, 32, 48, 256]
    base_img = render_icon_frame(256)
    base_img.save(
        output_path,
        format="ICO",
        sizes=[(s, s) for s in sizes],
    )
    return output_path


if __name__ == "__main__":
    icon_file = generate_app_icon()
    print(f"Generated icon: {icon_file} ({icon_file.stat().st_size} bytes)")
