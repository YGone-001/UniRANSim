# UniRANSim branding assets

Official, owner-approved UniRANSim branding. These files are the source of truth
for the README, documentation, project pages and presentations.

| Asset | File | Format / size |
|---|---|---|
| Horizontal banner (vector) | `uniransim-banner.svg` | SVG (self-contained vector paths/gradients) |
| Horizontal banner (raster) | `uniransim-banner.png` | PNG, 2400 × 700, RGBA |
| Vertical logo lockup (vector) | `uniransim-logo.svg` | SVG |
| Vertical logo lockup (raster) | `uniransim-logo.png` | PNG, 1680 × 1040, RGBA |

## Usage

- Reference with a repository-relative path, for example
  `assets/branding/uniransim-banner.svg`; do not hotlink from `reports/` and do
  not use fixed `raw.githubusercontent.com` branch URLs.
- The root `README.md` uses the horizontal SVG banner at ~850 px width with the
  existing badges below it.
- The SVG artwork preserves its aspect ratio and includes no scripts, event
  handlers or external references; the raster variants keep transparent
  backgrounds.

## Preservation

Do not regenerate, redraw, recolor, crop or replace the owner-approved artwork,
and do not convert the SVGs into raster wrappers. Keep copies byte-identical to
the supplied originals. Do not embed laboratory identifiers or private
operational data.

## Note on formats

The owner supplied the raster banner as a **PNG** (`uniransim-banner.png`,
2400 × 700) rather than a WebP; the bytes are preserved and used as the canonical
raster banner. If a WebP is later provided, add it alongside without altering
this artwork.

## Scope

Branding assets are repository documentation resources only. They are not part
of any CMake target or runtime installation and do not imply a GUI, packaging
system or physical RF capability.
