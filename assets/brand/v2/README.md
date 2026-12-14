# Zweihander brand, variant 2

The quillons turn down, and the open frame continues their angle and hugs the
blade. The frame is open under the guard and at the bottom, where the point
passes through. Variant 1 sits in the folder above and is unchanged.

Grid: 64 units, sword axis at x = 32, frame stroke 2. Proportions: blade
4.5 wide and about 44 long (about 10:1), grip 11, pommel 4.5 wide, crossguard
12 plus the down-turned tips. The hilt is about a third of the blade. The
fuller is a 0.75-unit cut. Below 48 px use `zweihander-favicon.svg`.

The app icon (`zweihander-icon.svg`, `zweihander-icon-*.png`) uses a different
composition so the square does not look empty: the open hexagon moves out to
the icon's edge (stroke 2.5) and the sword grows to fill the height. The logo
(`zweihander-logo*.svg`, wordmark "Zweihander") uses this composition too;
only the `zweihander-mark*.svg` files keep the tight frame. `zweihander-favicon.svg` and the 16 and
32 px PNGs use a 16-unit drawing of the icon composition. Other options that
were considered are in `options/`.

Colors follow the TUI palette in `crates/zwei-tui/src/theme.rs` ("steel and
purple"): the sword is steel, the frame is the focus purple.

| Color | Hex | TUI constant |
|---|---|---|
| Ink | `#0B0E13` | background |
| Steel | `#DADADA` | `TEXT` |
| Purple | `#B5A0FA` | `ACCENT` |

On light backgrounds use the ink-only files; the purple is too light on white.

Flat fills only: no gradients, shadows or glow.
