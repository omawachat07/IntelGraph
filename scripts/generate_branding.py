"""
Branding Generator for IntelGraph.
Generates genuine vector SVG artwork and raster favicons for:
- intelgraph-icon.svg
- intelgraph-logo.svg
- intelgraph-logo-dark.svg
- intelgraph-logo-light.svg
- intelgraph-monochrome.svg
- favicon.svg
- favicon.png
- favicon.ico
"""

import math
from pathlib import Path

from PIL import Image, ImageDraw

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets" / "branding"
ASSETS_DIR.mkdir(parents=True, exist_ok=True)

# -----------------------------------------------------------------------------
# SVG Generators
# -----------------------------------------------------------------------------


def get_symbol_svg_elements(scale=1.0, tx=0.0, ty=0.0, color_mode="dark"):
    """
    Generate the mathematical SVG nodes and edges of the IntelGraph network nexus.
    Center: (32, 32), R=20 in 64x64 coordinate space.
    """
    if color_mode == "light":
        accent = "#00A876"
        cyan = "#0284C7"
        border = "#CBD5E1"
        node_fill = "#F8FAFC"
        core_fill = "#00A876"
    elif color_mode == "mono":
        accent = "#F0F3FA"
        cyan = "#F0F3FA"
        border = "#F0F3FA"
        node_fill = "#0D0F14"
        core_fill = "#F0F3FA"
    else:  # dark default
        accent = "#00E5A3"
        cyan = "#38BDF8"
        border = "#252B3D"
        node_fill = "#161922"
        core_fill = "#00E5A3"

    cx, cy = 32.0, 32.0
    r = 20.0

    # 5 outer satellite nodes at 0°, 72°, 144°, 216°, 288°
    satellites = []
    for i in range(5):
        angle = -math.pi / 2 + i * (2 * math.pi / 5)
        x = cx + r * math.cos(angle)
        y = cy + r * math.sin(angle)
        satellites.append((round(x, 1), round(y, 1)))

    n_top = satellites[0]  # (32.0, 12.0)
    n_right = satellites[1]  # (51.0, 25.8)
    n_br = satellites[2]  # (43.8, 48.2)
    n_bl = satellites[3]  # (20.2, 48.2)
    n_left = satellites[4]  # (13.0, 25.8)

    svg_lines = [
        f'<g transform="translate({tx},{ty}) scale({scale})">',
        # Outer pentagon structural perimeter edges
        f'  <polygon points="{n_top[0]},{n_top[1]} {n_right[0]},{n_right[1]} {n_br[0]},{n_br[1]} {n_bl[0]},{n_bl[1]} {n_left[0]},{n_left[1]}" '
        f'fill="none" stroke="{border}" stroke-width="1.6" stroke-linejoin="round" />',
        # Cross-correlation analytical hypothesis edge (dashed)
        f'  <line x1="{n_left[0]}" y1="{n_left[1]}" x2="{n_right[0]}" y2="{n_right[1]}" '
        f'stroke="{cyan}" stroke-width="1.4" stroke-dasharray="3,2.5" stroke-opacity="0.75" />',
        f'  <line x1="{n_bl[0]}" y1="{n_bl[1]}" x2="{n_top[0]}" y2="{n_top[1]}" '
        f'stroke="{border}" stroke-width="1.2" stroke-opacity="0.6" />',
        f'  <line x1="{n_br[0]}" y1="{n_br[1]}" x2="{n_top[0]}" y2="{n_top[1]}" '
        f'stroke="{border}" stroke-width="1.2" stroke-opacity="0.6" />',
        # Radial evidence edges from central nexus to all satellites
        f'  <line x1="{cx}" y1="{cy}" x2="{n_top[0]}" y2="{n_top[1]}" stroke="{accent}" stroke-width="2.2" stroke-linecap="round" />',
        f'  <line x1="{cx}" y1="{cy}" x2="{n_right[0]}" y2="{n_right[1]}" stroke="{accent}" stroke-width="2.0" stroke-linecap="round" />',
        f'  <line x1="{cx}" y1="{cy}" x2="{n_br[0]}" y2="{n_br[1]}" stroke="{accent}" stroke-width="2.0" stroke-linecap="round" />',
        f'  <line x1="{cx}" y1="{cy}" x2="{n_bl[0]}" y2="{n_bl[1]}" stroke="{accent}" stroke-width="2.0" stroke-linecap="round" />',
        f'  <line x1="{cx}" y1="{cy}" x2="{n_left[0]}" y2="{n_left[1]}" stroke="{accent}" stroke-width="2.0" stroke-linecap="round" />',
        # Satellite Nodes
        f'  <circle cx="{n_top[0]}" cy="{n_top[1]}" r="4.2" fill="{node_fill}" stroke="{accent}" stroke-width="2.0" />',
        f'  <circle cx="{n_right[0]}" cy="{n_right[1]}" r="3.6" fill="{cyan}" />',
        f'  <circle cx="{n_br[0]}" cy="{n_br[1]}" r="3.6" fill="{accent}" />',
        f'  <circle cx="{n_bl[0]}" cy="{n_bl[1]}" r="3.6" fill="{accent}" />',
        f'  <circle cx="{n_left[0]}" cy="{n_left[1]}" r="3.6" fill="{cyan}" />',
        # Central Nexus Hub (Double Ring)
        f'  <circle cx="{cx}" cy="{cy}" r="7.5" fill="{node_fill}" stroke="{accent}" stroke-width="2.2" />',
        f'  <circle cx="{cx}" cy="{cy}" r="3.6" fill="{core_fill}" />',
        "</g>",
    ]
    return "\n".join(svg_lines)


def generate_icon_svg():
    content = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">',
        get_symbol_svg_elements(scale=1.0, tx=0, ty=0, color_mode="dark"),
        "</svg>",
    ]
    return "\n".join(content)


def generate_favicon_svg():
    content = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" fill="none">',
        '  <rect width="64" height="64" rx="14" fill="#0D0F14" />',
        get_symbol_svg_elements(scale=0.88, tx=3.8, ty=3.8, color_mode="dark"),
        "</svg>",
    ]
    return "\n".join(content)


def generate_horizontal_logo_svg(color_mode="dark"):
    if color_mode == "light":
        text_primary = "#0D0F14"
        text_accent = "#00A876"
        text_sub = "#656D84"
    elif color_mode == "mono":
        text_primary = "#F0F3FA"
        text_accent = "#F0F3FA"
        text_sub = "#9BA3B8"
    else:  # dark
        text_primary = "#F0F3FA"
        text_accent = "#00E5A3"
        text_sub = "#9BA3B8"

    content = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 260 48" width="260" height="48" fill="none">',
        get_symbol_svg_elements(scale=0.68, tx=2, ty=2, color_mode=color_mode),
        '  <text x="54" y="27" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, \'IBM Plex Sans\', sans-serif" font-size="21" font-weight="600" fill="'
        + text_primary
        + '" letter-spacing="-0.4px">',
        '    Intel<tspan font-weight="700" fill="' + text_accent + '">Graph</tspan>',
        "  </text>",
        '  <text x="54.5" y="40" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, \'IBM Plex Sans\', sans-serif" font-size="7.5" font-weight="600" fill="'
        + text_sub
        + '" letter-spacing="1.1px">',
        "    THREAT INTELLIGENCE WORKBENCH",
        "  </text>",
        "</svg>",
    ]
    return "\n".join(content)


# -----------------------------------------------------------------------------
# Raster PNG & ICO Generator via Pillow
# -----------------------------------------------------------------------------


def render_raster_icon(size=64):
    """Draw high quality pixel art / raster icon for favicon at given resolution."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Optional rounded squircle background for standalone icons
    r_corner = int(size * 0.22)
    draw.rounded_rectangle([0, 0, size - 1, size - 1], radius=r_corner, fill=(13, 15, 20, 255))

    cx, cy = size / 2.0, size / 2.0
    radius = size * 0.32

    satellites = []
    for i in range(5):
        angle = -math.pi / 2 + i * (2 * math.pi / 5)
        x = cx + radius * math.cos(angle)
        y = cy + radius * math.sin(angle)
        satellites.append((x, y))

    # Perimeter polygon
    poly_pts = [(int(p[0]), int(p[1])) for p in satellites]
    border_col = (37, 43, 61, 255)
    draw.polygon(poly_pts, outline=border_col, width=max(1, int(size * 0.025)))

    # Cross connection
    cyan_col = (56, 189, 248, 200)
    draw.line([satellites[4], satellites[1]], fill=cyan_col, width=max(1, int(size * 0.02)))

    # Radial lines
    mint_col = (0, 229, 163, 255)
    edge_w = max(1, int(size * 0.035))
    for s in satellites:
        draw.line([(cx, cy), s], fill=mint_col, width=edge_w)

    # Satellite nodes
    sat_r = max(2, int(size * 0.065))
    for idx, (sx, sy) in enumerate(satellites):
        if idx == 0:
            # Top node
            draw.ellipse(
                [sx - sat_r, sy - sat_r, sx + sat_r, sy + sat_r],
                fill=(22, 25, 34, 255),
                outline=mint_col,
                width=max(1, int(size * 0.03)),
            )
        elif idx in (1, 4):
            # Cyan nodes
            draw.ellipse([sx - sat_r, sy - sat_r, sx + sat_r, sy + sat_r], fill=cyan_col)
        else:
            # Mint nodes
            draw.ellipse([sx - sat_r, sy - sat_r, sx + sat_r, sy + sat_r], fill=mint_col)

    # Central Nexus
    nexus_r = max(3, int(size * 0.11))
    core_r = max(1, int(size * 0.055))
    draw.ellipse(
        [cx - nexus_r, cy - nexus_r, cx + nexus_r, cy + nexus_r],
        fill=(22, 25, 34, 255),
        outline=mint_col,
        width=max(1, int(size * 0.035)),
    )
    draw.ellipse([cx - core_r, cy - core_r, cx + core_r, cy + core_r], fill=mint_col)

    return img


def main():
    print("[*] Generating vector SVG branding assets...")

    # 1. intelgraph-icon.svg
    icon_svg = generate_icon_svg()
    (ASSETS_DIR / "intelgraph-icon.svg").write_text(icon_svg, encoding="utf-8")
    print("  [+] Saved: assets/branding/intelgraph-icon.svg")

    # 2. favicon.svg
    fav_svg = generate_favicon_svg()
    (ASSETS_DIR / "favicon.svg").write_text(fav_svg, encoding="utf-8")
    print("  [+] Saved: assets/branding/favicon.svg")

    # 3. intelgraph-logo.svg (Primary horizontal dark)
    logo_dark_svg = generate_horizontal_logo_svg("dark")
    (ASSETS_DIR / "intelgraph-logo.svg").write_text(logo_dark_svg, encoding="utf-8")
    (ASSETS_DIR / "intelgraph-logo-dark.svg").write_text(logo_dark_svg, encoding="utf-8")
    print("  [+] Saved: assets/branding/intelgraph-logo.svg")
    print("  [+] Saved: assets/branding/intelgraph-logo-dark.svg")

    # 4. intelgraph-logo-light.svg
    logo_light_svg = generate_horizontal_logo_svg("light")
    (ASSETS_DIR / "intelgraph-logo-light.svg").write_text(logo_light_svg, encoding="utf-8")
    print("  [+] Saved: assets/branding/intelgraph-logo-light.svg")

    # 5. intelgraph-monochrome.svg
    logo_mono_svg = generate_horizontal_logo_svg("mono")
    (ASSETS_DIR / "intelgraph-monochrome.svg").write_text(logo_mono_svg, encoding="utf-8")
    print("  [+] Saved: assets/branding/intelgraph-monochrome.svg")

    # 6. Generate raster PNG and ICO favicons
    print("[*] Generating raster PNG and multi-size ICO assets...")
    sizes = [16, 32, 48, 64, 128, 256]
    images = {}
    for s in sizes:
        img = render_raster_icon(s)
        images[s] = img
        img.save(ASSETS_DIR / f"favicon_{s}x{s}.png")

    # Save primary 32x32 / 48x48 as favicon.png
    images[48].save(ASSETS_DIR / "favicon.png")
    print("  [+] Saved: assets/branding/favicon.png")

    # Save multi-size favicon.ico (16, 32, 48)
    images[32].save(
        ASSETS_DIR / "favicon.ico",
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48)],
        append_images=[images[16], images[48]],
    )
    print("  [+] Saved: assets/branding/favicon.ico")

    print("[+] All branding assets successfully generated!")


if __name__ == "__main__":
    main()
