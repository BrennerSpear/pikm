# PiKM 3D-Printable Case (Dodeca Pi Hat)

A low-profile, 3-piece snap-fit enclosure for a headerless **Raspberry Pi Zero 2 W** designed to sit cleanly on top of a Mac mini with a single rear USB-C cable exit.

- **Download all STLs:** [`pikm-case-stl.zip`](./pikm-case-stl.zip)
- **Individual files (millimeters, print-oriented):**
  - [`01-base-tray-phosphor.stl`](./01-base-tray-phosphor.stl) — vented base tray with Pi Zero 2 W mounting bosses
  - [`02-outer-shell-obsidian.stl`](./02-outer-shell-obsidian.stl) — 12-sided outer shell with rear USB cable notch
  - [`03-medallion-phosphor.stl`](./03-medallion-phosphor.stl) — top dodecahedron inlay medallion

> **Status:** Digital prototype (every STL verified watertight and single-body). Physical test-print and thermal fit check are in progress — check your USB plug overmold clearance before final assembly.

## Recommended Print Settings

- **Nozzle:** 0.4 mm
- **Layer height:** 0.2 mm
- **Perimeters / walls:** 3
- **Supports:** None required (enable bridge cooling)
- **Orientation:**
  - `01-base-tray-phosphor.stl` — flat on its slotted rails
  - `02-outer-shell-obsidian.stl` — face-down on a smooth build plate
  - `03-medallion-phosphor.stl` — engraved face up

## Assembly

1. Insert your **microSD card** into the headerless Pi Zero 2 W before closing the case.
2. Seat the Pi Zero 2 W on the four base tray bosses with its micro-USB ports facing the rear notch. Secure with **M2.5 × 5 mm** screws (check screw length so they don't bottom out).
3. Plug your micro-USB-to-USB-C data cable into the Pi's inner **`USB`** port (modeled plug clearance is 10 × 5.4 mm).
4. Lower the outer shell evenly over the cable and press it onto the base tray, then press the top medallion into its tapered seat (both joints use a friction fit with narrow interference ribs).

## License

MIT (same as the parent [PiKM](../LICENSE) repository).
