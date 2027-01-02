#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["manifold3d", "numpy", "trimesh"]
# ///
"""Two-part case for a VaultKey on a Seeed XIAO ESP32-S3 with header pins.

    uv run vaultkey_case.py

or install manifold3d, numpy and trimesh, then run it with python.

Writes a base and a lid per coin size into stl/. Every dimension is in mm.

Coordinates: X runs along the board, with X=0 the inside face of the USB-C end
wall; Y across it; Z up from the bed. The lid is modelled in place and flipped
for printing, so its outside face is on the bed.

- The board drops straight in, pins down, onto a ledge at each end. The USB-C
  opening is a slot open at the top; a tongue on the lid closes it. (A closed
  window would need the board tilted in, and the header pins do not leave room
  for that.)
- Plugging in pushes the board against two stops at the far end, pulling out
  pushes the PCB against the USB-C end wall.
- The lid holds the board down: the tongue at the USB-C end, two fingers at the
  far corners.
- The coin is the touch pad. It is glued into a recess in the outside of the
  lid, with a hole for the solder joint and wire. The recess floor keeps it off
  the electronics.
- A thin strip of lid next to the USB-C lets the LEDs shine through.
- The notch in the far wall is for an antenna lead, for prying the lid off, and
  gives a small view of the LEDs.
"""

from pathlib import Path

import numpy as np
from manifold3d import CrossSection, Manifold

# --- board: XIAO ESP32-S3 with headers; see README.md for sources ---------
BOARD_L, BOARD_W, PCB_T = 21.0, 17.8, 1.0
USB_W, USB_H, USB_OUT = 8.94, 3.2, 1.3     # shell; USB_OUT = past the PCB edge
PARTS_H = 2.6                              # tallest part, USB-C excluded
HEADER_H, PIN_LEN = 2.5, 6.0               # header plastic, pin below it
PIN_ROOM = 1.0                             # free space below the pins
# --- coins: diameter, thickness --------------------------------------------
# Add an entry to get a case for another coin. The case grows to fit.
COINS = {"dime": (17.9, 1.35)}
# --- case ------------------------------------------------------------------
CLR = 0.15          # board to pocket, and lid skirt to wall, per side
WALL, USB_WALL, FLOOR = 1.6, 1.2, 1.2
SKIRT_T, SKIRT_H = 1.2, 3.0
SNAP = 0.35         # ridge height; interference is SNAP - CLR
COIN_CLR, COIN_FLOOR, COIN_PROUD, RIM = 0.15, 0.8, 0.2, 1.2
COIN_X0 = 5.5       # recess starts here, leaving the LED strip
MIN_IN_L, MIN_IN_W = 24.5, 20.9

SEAT = FLOOR + PIN_ROOM + PIN_LEN + HEADER_H    # underside of the PCB
PCB_TOP = SEAT + PCB_T
SPLIT = PCB_TOP + USB_H + 1.0                   # top of base, underside of lid
PL, PW = BOARD_L + 2 * CLR, BOARD_W + 2 * CLR
OUT = Path(__file__).resolve().parent / "stl"


def box(x0, x1, y0, y1, z0, z1):
    return Manifold.cube([x1 - x0, y1 - y0, z1 - z0]).translate([x0, y0, z0])


def rbox(x0, x1, y0, y1, z0, z1, r=2.0):
    cs = CrossSection.square([x1 - x0 - 2 * r, y1 - y0 - 2 * r]).offset(
        r, quality=48)
    return cs.extrude(z1 - z0).translate([x0 + r, y0 + r, z0])


def prism(yz, x0, x1):
    """Extrude a polygon given in (y, z) along X."""
    area = sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(yz, yz[1:] + yz[:1]))
    cs = CrossSection([yz if area > 0 else yz[::-1]])
    # (y, z, h) -> (x=h, y, z)
    return cs.extrude(x1 - x0).transform(
        np.array([[0, 0, 1, x0], [1, 0, 0, 0], [0, 1, 0, 0]], dtype=float))


def size(coin_d):
    in_w = max(MIN_IN_W, coin_d + 2 * COIN_CLR + 2 * RIM - 2 * WALL)
    in_l = max(MIN_IN_L, COIN_X0 + coin_d + 2 * COIN_CLR + RIM - WALL)
    return in_l, in_w / 2


def ridge(s, y, z, h, grow=0.0):
    """Snap ridge along X on the plane y (side s), sticking out by h."""
    g = h + grow
    return prism([(s * y, z - g), (s * (y + g), z), (s * y, z + g)], 8.0 - grow, 16.0 + grow)


def base(coin_d):
    L, W = size(coin_d)
    b = rbox(-USB_WALL, L + WALL, -W - WALL, W + WALL, 0, SPLIT)
    b -= box(0, L, -W, W, FLOOR, SPLIT + 1)
    hw = PW / 2
    # Ledges stop short of the header plastic, which starts 1.6 from the PCB end.
    b += box(0, 1.5, -hw, hw, FLOOR, SEAT)
    b += box(PL - 1.5, PL + 1.2, -hw, hw, FLOOR, SEAT)
    for s in (-1, 1):
        g0, g1 = sorted((s * hw, s * W))
        b += box(0, 1.4, g0, g1, FLOOR, PCB_TOP)              # side guides
        b += box(PL - 1.4, PL + 1.2, g0, g1, FLOOR, PCB_TOP)
        t0, t1 = sorted((s * 5.0, s * W))
        b += box(PL, PL + 1.2, t0, t1, FLOOR, PCB_TOP + 0.8)  # stops
        b -= ridge(s, W, SPLIT - 1.7, SNAP, grow=0.1)         # snap groove
    u = USB_W / 2 + 0.25
    b -= box(-USB_WALL - 1, 0.01, -u, u, PCB_TOP - 0.1, SPLIT + 1)
    b -= box(L - 0.01, L + WALL + 1, -1.5, 1.5, SPLIT - 2.0, SPLIT + 1)
    return b


def lid(coin_d, coin_t):
    L, W = size(coin_d)
    depth = coin_t - COIN_PROUD
    top = SPLIT + COIN_FLOOR + depth
    m = rbox(-USB_WALL, L + WALL, -W - WALL, W + WALL, SPLIT, top)
    r = coin_d / 2 + COIN_CLR
    cx = COIN_X0 + r
    m -= Manifold.cylinder(depth + 1, r, r, 96).translate([cx, 0, SPLIT + COIN_FLOOR])
    m -= Manifold.cylinder(9, 3.5, 3.5, 48).translate([cx, 0, SPLIT - 4])   # solder joint
    m -= box(1.4, 4.4, -6.5, 6.5, SPLIT - 1, top - 0.6)                    # LED strip
    # Tongue that closes the USB-C slot and holds that end down.
    m += box(-USB_WALL, 0, -(USB_W / 2 + 0.05), USB_W / 2 + 0.05,
             PCB_TOP + USB_H + 0.15, SPLIT + 0.01)
    # Skirt: separate springs on the sides and far end, gaps at the corners.
    zs, yo = SPLIT - SKIRT_H, W - CLR
    for s in (-1, 1):
        y0, y1 = sorted((s * yo, s * (yo - SKIRT_T)))
        m += box(1.6, L - 2.4, y0, y1, zs, SPLIT + 0.01)
        m += ridge(s, yo, SPLIT - 1.7, SNAP)
        f0, f1 = sorted((s * 2.5, s * (yo - 2.4)))
        m += box(L - CLR - SKIRT_T, L - CLR, f0, f1, zs, SPLIT + 0.01)
        # Finger on the PCB's far corner, with a 45 degree underside in print.
        zf, yi = PCB_TOP + 0.15, BOARD_W / 2 - 1.0
        run = yo - SKIRT_T - yi
        m += prism([(s * yo, zf), (s * yi, zf), (s * yi, zf + 0.6),
                    (s * (yo - SKIRT_T), min(zf + 0.6 + run, SPLIT)), (s * (yo - SKIRT_T), SPLIT + 0.01),
                    (s * yo, SPLIT + 0.01)], PL - 1.4, PL - 0.2)
    return m, top


def mock(coin_d, coin_t, top):
    """The electronics, to check that nothing collides."""
    x0, w = CLR, BOARD_W / 2
    b = box(x0, x0 + BOARD_L, -w, w, SEAT, PCB_TOP)
    b += box(x0 - USB_OUT, x0 + 6.0, -USB_W / 2, USB_W / 2, PCB_TOP, PCB_TOP + USB_H)
    first = x0 + (BOARD_L - 6 * 2.54) / 2
    for s in (-1, 1):
        yc = s * 7.62
        b += box(first - 1.27, first + 6 * 2.54 + 1.27, yc - 1.27, yc + 1.27, SEAT - HEADER_H, SEAT)
        for i in range(7):
            x = first + i * 2.54
            b += box(x - 0.32, x + 0.32, yc - 0.32, yc + 0.32, SEAT - HEADER_H - PIN_LEN, PCB_TOP + 1.5)
    b += box(x0 + 7.0, x0 + 19.0, -6.0, 6.0, PCB_TOP, PCB_TOP + PARTS_H)
    coin = Manifold.cylinder(coin_t, coin_d / 2, coin_d / 2, 96).translate(
        [COIN_X0 + coin_d / 2 + COIN_CLR, 0, top - coin_t + COIN_PROUD])
    return b, coin


def save(m, name):
    import trimesh
    me = m.to_mesh()
    t = trimesh.Trimesh(np.asarray(me.vert_properties)[:, :3], np.asarray(me.tri_verts))
    assert t.is_watertight, name
    t.export(OUT / name)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for tag, (d, t) in COINS.items():
        b = base(d)
        l, top = lid(d, t)
        board, coin = mock(d, t, top)
        for n, m in (("base", b), ("lid", l)):
            assert m.status().name == "NoError", m.status()
            assert len(m.decompose()) == 1, f"{n} is in {len(m.decompose())} pieces"
        for n, a, c in (("board/base", board, b), ("board/lid", board, l), ("coin/lid", coin, l),
                        ("coin/board", coin, board), ("lid/base", l, b)):
            v = (a ^ c).volume()
            assert v < 0.01, f"{n} collide: {v:.2f} mm3"
        bb = (b + l).bounding_box()
        print(f"{tag:7s} closed case {bb[3]-bb[0]:.1f} x {bb[4]-bb[1]:.1f} x {bb[5]-bb[2]:.1f} mm "
              f"(+{COIN_PROUD} coin), pins {SEAT-HEADER_H-PIN_LEN-FLOOR:.1f} above floor, "
              f"coin back {top + COIN_PROUD - t - PCB_TOP - PARTS_H:.1f} above parts")
        save(b, f"vaultkey_base_{tag}.stl")
        save(l.rotate([180, 0, 0]).translate([0, 0, top]), f"vaultkey_lid_{tag}.stl")
