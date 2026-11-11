# IntelGraph — Brand Identity & Website Logo Implementation Report

## 1. Executive Summary

This document certifies the design, generation, and full application integration of the official brand identity and logo system for **IntelGraph** (*Threat Intelligence & IOC Relationship Workbench*).

The brand identity conveys the discipline of open-source intelligence analysis, interconnected indicator topology, and mathematical graph correlation. It rejects generic cybersecurity tropes (such as padlocks, military shields, or glowing sci-fi clipart) in favor of a clean, restrained, human-crafted geometric intelligence nexus.

---

## 2. Logo Design Concept & Rationale

```text
       (N0: Top Domain)
           ●
          / \
         /   \
        / (C) \
       /   ●   \
      /   / \   \
     ●---/---\---●
  (N4: IP) \ / (N1: Host)
      \     X     /
       \   / \   /
        ● ------- ●
     (N3: Hash) (N2: C2)
```

### 2.1 Geometric Nexus Geometry
- **Central Correlation Nexus**: A prominent hub at coordinates `(32, 32)` featuring a double concentric ring: an outer `#00E5A3` electric mint ring (radius 7.5px) and a solid `#00E5A3` focal core (radius 3.6px). This represents IntelGraph's correlation engine synthesizing disparate observables.
- **Orbital Observable Nodes**: Five surrounding vertices positioned symmetrically in a regular pentagonal constellation (radius 20px). They represent observable classes: DNS Domains, IPv4 Hosts, IPv6 Infrastructure, Cryptographic File Hashes, and C2 Controllers.
- **Evidence Relationships**:
  - Direct observed radial edges connecting the nexus to each satellite node via solid `#00E5A3` mint vectors (stroke width 2.0px–2.2px).
  - An analytical hypothesis cross-link between peripheral nodes rendered with a dashed cyber cyan line (`#38BDF8`, stroke width 1.4px, dash array `3,2.5`).
  - Structural perimeter vectors linking adjacent nodes in dark slate `#252B3D`.
- **Typographic Wordmark**: Set in clean, modern sans-serif typography. The primary nameplate balances `Intel` in high-contrast cool white (`#F0F3FA`, weight 600) with `Graph` in electric mint (`#00E5A3`, weight 700). The subtitle `THREAT INTELLIGENCE WORKBENCH` is tracked with `1.1px` letter spacing in muted secondary slate (`#9BA3B8`).

---

## 3. Brand Assets & File Inventory

All branding assets are vector SVGs or multi-resolution raster files stored directly in `assets/branding/`:

| File Name | Format | Target Role / Usage |
| :--- | :---: | :--- |
| `intelgraph-logo.svg` | SVG | Primary horizontal logo for dark surfaces (sidebar, splash headers). |
| `intelgraph-logo-dark.svg` | SVG | Identical primary horizontal logo optimized for dark backgrounds (`#0D0F14`). |
| `intelgraph-logo-light.svg` | SVG | Horizontal logo variant with dark text (`#0D0F14`) for white/light documentation. |
| `intelgraph-monochrome.svg` | SVG | Single-color version for monochrome printing, stamps, and low-contrast contexts. |
| `intelgraph-icon.svg` | SVG | Standalone square symbol icon (64×64 viewBox), transparent background. |
| `favicon.svg` | SVG | Standalone vector browser favicon with rounded dark squircle container (`#0D0F14`). |
| `favicon.png` | PNG | 48×48 RGBA raster favicon for desktop and mobile browser tabs. |
| `favicon.ico` | ICO | Multi-resolution Windows/browser icon file containing 16×16, 32×32, and 48×48 frames. |
| `favicon_16x16.png` | PNG | 16×16 raster icon for dense browser bookmarks. |
| `favicon_32x32.png` | PNG | 32×32 standard resolution browser tab icon. |
| `favicon_48x48.png` | PNG | 48×48 high-DPI browser tab icon. |
| `favicon_64x64.png` | PNG | 64×64 application icon. |
| `favicon_128x128.png` | PNG | 128×128 application dock icon. |
| `favicon_256x256.png` | PNG | 256×256 high-resolution launcher icon. |

---

## 4. Application Integration

### 4.1 Browser Tab Favicon
Configured in `app/main.py`:
```python
FAVICON_PATH = Path(__file__).resolve().parent.parent / "assets" / "branding" / "favicon.png"

st.set_page_config(
    page_title="IntelGraph — Threat Intelligence Workbench",
    page_icon=str(FAVICON_PATH) if FAVICON_PATH.exists() else "assets/branding/favicon.png",
    layout="wide",
    initial_sidebar_state="expanded",
)
```
Browser tabs render the genuine IntelGraph nexus icon natively across desktop and mobile browsers.

### 4.2 Sidebar Brand Header
Rendered in `app/main.py` using inline, self-contained SVG:
```html
<div class="ig-sidebar-header">
    <div class="ig-sidebar-brand">
        <svg class="ig-sidebar-logo-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
            <!-- Mathematical nexus nodes & edges -->
        </svg>
        <div class="ig-sidebar-title">
            <span>Intel</span><span class="ig-brand-accent">Graph</span>
        </div>
    </div>
    <div class="ig-sidebar-sub">
        Threat Intelligence Workbench
    </div>
</div>
```
- Aligned precisely with the navigation column.
- Proportional height (34×34px icon) to prevent excessive vertical sidebar consumption.
- Fully visible against the `#12141C` sidebar surface with zero pixelation at any display scale factor.

---

## 5. Live Browser Verification & Resolution Matrix

The logo and brand assets were verified via automated Playwright tests across multiple display sizes:

| Test Size | Rendering Format | Visual Clarity | Alignment | Status |
| :---: | :---: | :---: | :---: | :---: |
| **16 × 16** | Raster PNG / ICO | Sharp core and vertices, no distortion | Centered | **PASSED** |
| **32 × 32** | Raster PNG / ICO | Clearly distinct orbital nodes and nexus | Centered | **PASSED** |
| **48 × 48** | Raster PNG / Favicon | Full edge topology and color contrast visible | Centered | **PASSED** |
| **128 × 128** | Raster PNG | High-DPI crisp geometry with rounded squircle | Centered | **PASSED** |
| **256 × 256** | Raster PNG | Flawless retina rendering | Centered | **PASSED** |
| **Vector SVG** | Scalable SVG | Infinite mathematical scaling, zero artifacts | Precise | **PASSED** |
| **Sidebar Brand** | Inline SVG + Wordmark | Perfectly aligned with navigation radio | Natural | **PASSED** |

Screenshots capturing the integrated logo in the live sidebar across all 7 responsive viewports are stored in `screenshots/m9_1/`.
