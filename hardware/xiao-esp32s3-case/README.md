# Case for the Seeed Studio XIAO ESP32-S3

A small two-part, 3D-printed case with a snap-on lid. A US dime in the lid is the touch pad.

| Unplugged | Plugged in, LEDs shining through |
| --- | --- |
| ![The closed translucent case from above, with a dime set into the lid](images/case-top.jpg) | ![The case plugged in, with the yellow and red LEDs shining through the lid](images/case-leds.jpg) |

This version is for a board with its **header pins left on**, pointing down. That makes the case taller than a bare board would need.

| File | Part |
| --- | --- |
| [`stl/vaultkey_base_dime.stl`](stl/vaultkey_base_dime.stl) | Base |
| [`stl/vaultkey_lid_dime.stl`](stl/vaultkey_lid_dime.stl) | Lid |
| [`vaultkey_case.py`](vaultkey_case.py) | Script that generates both, with all dimensions as parameters |

## Dimensions

All in mm.

**Board**

| Dimension | Value | Source |
| --- | --- | --- |
| Length x width | 21.0 x 17.8 | [Seeed's specification](https://wiki.seeedstudio.com/xiao_esp32s3_getting_started/) |
| PCB thickness | 1.0 | Design value |
| USB-C connector, width x height | 8.94 x 3.2 | Design value |
| USB-C overhang past the PCB edge | 1.3 | Design value |
| Tallest other part above the PCB | 2.6 | Design value |
| Header plastic below the PCB | 2.5 | Design value |
| Pin length below the header plastic | 6.0 | Design value |
| PCB underside to pin tips | 8.5 | Sum of the two above |

Seeed does not list the design values in its specification. They are what the model uses, not caliper measurements, but our board fit the printed case perfectly. Header pins vary, so check yours before printing.

**Case**

| Dimension | Value |
| --- | --- |
| Closed case, length x width x height | 27.3 x 24.1 x 17.8, plus 0.2 where the coin stands proud |
| Free space below the pins | 1.0 |
| Clearance around the board | 0.15 per side |
| Coin recess, diameter x depth | 18.2 x 1.15 |
| Coin (US dime), diameter x thickness | 17.9 x 1.35 |
| Hole behind the coin for the wire | 7.0 diameter |

## Printing

- Print both parts as they are oriented in the files, without supports. The lid's outside face goes on the bed.
- **Use translucent filament.** Ours was printed that way so the LEDs shine through the case. The lid is also only 0.6 mm thick in a strip next to the USB-C port.
- **The coin fit is tight.** On our printer the dime only just went in. If yours does not fit, increase `COIN_CLR` in the script.
- The small notch at the back, opposite the USB-C port, gives *some* view of the LEDs, but may not be enough with opaque filament.

## Assembly

1. Solder a wire from the coin to the touch GPIO. Our build uses `D0` (`GPIO 1`).
2. Glue the coin into the recess on the outside of the lid, with the wire going through the hole.
3. Lower the board into the base, pins down, and snap the lid on. To open it, pry at the notch.

Before closing it, note that:

- **There is no opening for the `BOOT` button.** The case needs firmware with touch pad support, and you must open it to use `BOOT`.
- **There is no dedicated space for an antenna.** The flat antenna supplied with our board did not fit, and Bluetooth range is poor without one.

## Changing the design

The parameters are at the top of `vaultkey_case.py`. With [uv](https://docs.astral.sh/uv/) installed, this regenerates the STL files:

```bash
uv run vaultkey_case.py
```

- **Another coin:** add its diameter and thickness to `COINS`. The case grows to fit.
- **Other headers:** change `HEADER_H`, `PIN_LEN` and `PIN_ROOM`.

The script checks that the parts, board and coin do not collide before it writes the files.
