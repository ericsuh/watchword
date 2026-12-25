"""Draws the app icon: a watchtower whose door is a keyhole.

    python3 -I -B mise-tasks/app/app-icon.py

It writes Apps/Shared/Assets.xcassets/AppIcon.appiconset, which both apps are built with: one 1024-pixel picture for iOS
and iPadOS, and one for each size macOS uses. The pictures are square, with nothing rounded: Apple asks for square icons
on iOS, iPadOS and macOS, for the system to round
(https://developer.apple.com/design/human-interface-guidelines/app-icons). It does not say since which macOS; an older
one may show the square. They are 8-bit RGB with no alpha channel. To use another icon, change the drawing, or put
pictures under the same names and delete this script with DrawnIconTests in Tests/ScriptTests/test_app_icon.py; the
other test there holds for any icon. (An Icon Composer file named AppIcon may take their place, once
.github/scripts/assert-unsafe-confined.sh, which admits these files only, names it.)
https://developer.apple.com/documentation/xcode/configuring-your-app-icon

Not a mise task: it is run once, by whoever changes the drawing. Standard library only."""

import json
import math
import os
import struct
import zlib

FOLDER = os.path.join("Apps", "Shared", "Assets.xcassets", "AppIcon.appiconset")
IOS_PIXELS = 1024
MAC_POINTS = (16, 32, 128, 256, 512)

# The drawing, on a canvas 1024 by 1024 with y downwards.
SKY_TOP, SKY_BOTTOM, STONE, DOOR = (46, 78, 120), (17, 32, 56), (246, 237, 220), (24, 42, 70)
TOWER = ((250, 218), (378, 218), (378, 312), (448, 312), (448, 218), (576, 218), (576, 312), (646, 312), (646, 218),
         (774, 218), (774, 440), (708, 506), (708, 806), (316, 806), (316, 506), (250, 440))
KEYHOLE_EYE = (512, 540, 74)  # centre and radius
KEYHOLE_SLOT = ((482, 540), (542, 540), (574, 720), (450, 720))
LINES = 8  # how many lines each row of pixels is measured on


def polygon(corners, y):
    """The stretches of the horizontal line at y that lie inside a polygon."""
    ends = []
    for (x1, y1), (x2, y2) in zip(corners, corners[1:] + corners[:1]):
        if (y1 <= y) != (y2 <= y):
            ends.append(x1 + (y - y1) * (x2 - x1) / (y2 - y1))
    ends.sort()
    return list(zip(ends[::2], ends[1::2]))


def keyhole(y):
    x, middle, radius = KEYHOLE_EYE
    half = radius * radius - (y - middle) * (y - middle)
    eye = [(x - math.sqrt(half), x + math.sqrt(half))] if half > 0 else []
    both = eye + polygon(KEYHOLE_SLOT, y)
    # Both stretches are about the same middle, so the wider holds the other.
    return [max(both, key=lambda stretch: stretch[1] - stretch[0])] if both else []


def coverage(shape, row, pixels):
    """How much of each pixel in a row a shape covers, from 0 to 1."""
    covered, scale = [0.0] * pixels, 1024 / pixels
    for line in range(LINES):
        for start, end in shape((row + (line + 0.5) / LINES) * scale):
            start, end = start / scale, end / scale
            for x in range(int(start), min(pixels, math.ceil(end))):
                covered[x] += (min(end, x + 1) - max(start, x)) / LINES
    return covered


def mix(under, over, amount):
    return tuple(a + (b - a) * amount for a, b in zip(under, over))


def rows(pixels):
    """The drawing at a size, a row of RGB bytes at a time."""
    drawn = []
    for row in range(pixels):
        sky = mix(SKY_TOP, SKY_BOTTOM, (row + 0.5) / pixels)
        tower = coverage(lambda y: polygon(TOWER, y), row, pixels)
        door = coverage(keyhole, row, pixels)
        line = bytearray()
        for stone, dark in zip(tower, door):
            line += bytes(int(value + 0.5) for value in mix(mix(sky, STONE, stone), DOOR, dark))
        drawn.append(bytes(line))
    return drawn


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
