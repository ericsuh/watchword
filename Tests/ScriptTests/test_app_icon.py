"""The app icon has the sizes and the form Apple asks for
(https://developer.apple.com/documentation/xcode/configuring-your-app-icon), and while it is the placeholder it is what
mise-tasks/app/placeholder-icon.py draws."""

import json
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import support  # noqa: E402

SCRIPT = os.path.join(support.ROOT, "mise-tasks", "app", "placeholder-icon.py")
CATALOGUE = os.path.join("Apps", "Shared", "Assets.xcassets")


def tree(root):
    found = {}
    for directory, _, files in os.walk(root):
        for name in files:
            with open(os.path.join(directory, name), "rb") as handle:
                found[os.path.relpath(os.path.join(directory, name), root)] = handle.read()
    return found


class PlaceholderIconTests(support.ScriptTestCase):
    """Delete this with the script when the real icon takes the placeholder's place. AppIconTests stays."""

    def test_the_committed_pictures_are_what_the_script_draws(self):
        result = self.run_process([sys.executable, "-I", "-B", SCRIPT])
        self.assertEqual(result.returncode, 0, result.stderr)
        drawn, committed = tree(self.path(CATALOGUE)), tree(os.path.join(support.ROOT, CATALOGUE))
        self.assertEqual(sorted(drawn), sorted(committed))
        for name in drawn:
            if not name.endswith(".png"):
                self.assertEqual(drawn[name], committed[name], name)
        # zlib may pack the same pixels differently in another version, so pictures are compared unpacked.
        for name in (name for name in drawn if name.endswith(".png")):
            self.assertEqual(support.decode_png(drawn[name]), support.decode_png(committed[name]), name)


class AppIconTests(unittest.TestCase):
    def test_every_size_is_there_and_none_has_an_alpha_channel(self):
        folder = os.path.join(support.ROOT, CATALOGUE, "AppIcon.appiconset")
        with open(os.path.join(folder, "Contents.json"), encoding="utf-8") as handle:
            images = json.load(handle)["images"]
        ios = [image for image in images if image.get("platform") == "ios"]
        self.assertEqual([(image["idiom"], image["size"]) for image in ios], [("universal", "1024x1024")])
        mac = [(image["size"], image["scale"]) for image in images if image["idiom"] == "mac"]
        self.assertEqual(sorted(mac), sorted((f"{size}x{size}", scale) for size in (16, 32, 128, 256, 512)
                                             for scale in ("1x", "2x")))
        for image in images:
            with open(os.path.join(folder, image["filename"]), "rb") as handle:
                header = handle.read(33)
            pixels = int(image["size"].split("x")[0]) * int(image.get("scale", "1x")[0])
            self.assertEqual(struct.unpack(">IIBBBBB", header[16:29]), (pixels, pixels, 8, 2, 0, 0, 0), image)


if __name__ == "__main__":
    unittest.main()
