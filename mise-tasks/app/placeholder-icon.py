"""Draws the placeholder app icon: a plain W in a border of warning stripes, so nobody takes it for the real one.

    python3 -I -B mise-tasks/app/placeholder-icon.py

It writes Apps/Shared/Assets.xcassets/AppIcon.appiconset, which both apps are built with: one 1024-pixel picture for
iOS and iPadOS, and one for each size macOS uses. Every picture is 8-bit RGB with no alpha channel, because App Store
Connect takes no transparent iOS icon. To replace the icon, put the real pictures under the same names and delete this
script with the test of what it draws, PlaceholderIconTests in Tests/ScriptTests/test_app_icon.py; the other test there
holds for any icon. (An Icon Composer file named AppIcon may take their place, once
.github/scripts/assert-unsafe-confined.sh, which admits these files only, names it.)
https://developer.apple.com/documentation/xcode/configuring-your-app-icon

Not a mise task: it is run once, by whoever changes the drawing. Standard library only."""

import json
import os
import struct
import zlib

FOLDER = os.path.join("Apps", "Shared", "Assets.xcassets", "AppIcon.appiconset")
IOS_PIXELS = 1024
MAC_POINTS = (16, 32, 128, 256, 512)
LETTER = ("X...X", "X...X", "X...X", "X.X.X", "X.X.X", "XX.XX", "X...X")
PAPER, INK, STRIPE = (236, 238, 241), (44, 54, 68), (240, 178, 36)
BORDER, CELL = 112, 96


def colour(x, y):
    """The colour at a point of a 1024 by 1024 drawing."""
    if min(x, y, 1023 - x, 1023 - y) < BORDER:
        return INK if (x + y) // 80 % 2 else STRIPE
    column, row = (x - 272) // CELL, (y - 176) // CELL
    inside = 0 <= row < len(LETTER) and 0 <= column < len(LETTER[0])
    return INK if inside and LETTER[row][column] == "X" else PAPER


def rows(pixels):
    """The drawing at a size, a row of RGB bytes at a time, each pixel the colour at its middle."""
    middles = [(2 * place + 1) * 512 // pixels for place in range(pixels)]
    return [b"".join(bytes(colour(x, y)) for x in middles) for y in middles]


def png(pixels):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    header = struct.pack(">IIBBBBB", pixels, pixels, 8, 2, 0, 0, 0)
    drawing = zlib.compress(b"".join(b"\x00" + row for row in rows(pixels)), 9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", drawing) + chunk(b"IEND", b"")


def name(pixels):
    return f"icon-{pixels}.png"


def contents():
    """The asset catalogue's description of the set."""
    images = [{"filename": name(IOS_PIXELS), "idiom": "universal", "platform": "ios",
               "size": f"{IOS_PIXELS}x{IOS_PIXELS}"}]
    images += [{"filename": name(points * scale), "idiom": "mac", "scale": f"{scale}x", "size": f"{points}x{points}"}
               for points in MAC_POINTS for scale in (1, 2)]
    return {"images": images, "info": {"author": "xcode", "version": 1}}


def main():
    os.makedirs(FOLDER, exist_ok=True)
    described = {os.path.dirname(FOLDER): {"info": {"author": "xcode", "version": 1}}, FOLDER: contents()}
    for folder, description in described.items():
        with open(os.path.join(folder, "Contents.json"), "w", encoding="utf-8") as handle:
            json.dump(description, handle, indent=2)
            handle.write("\n")
    for pixels in sorted({IOS_PIXELS} | {points * scale for points in MAC_POINTS for scale in (1, 2)}):
        with open(os.path.join(FOLDER, name(pixels)), "wb") as handle:
            handle.write(png(pixels))


if __name__ == "__main__":
    main()
