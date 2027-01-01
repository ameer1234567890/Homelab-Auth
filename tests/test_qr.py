import json
import shutil
import subprocess
import unittest
import random

import helpers

try:
    import cv2
    import numpy as np
except ImportError:  # optional: CI installs opencv-python-headless
    cv2 = np = None

NODE = shutil.which("node")

JS = r"""
const QR = require(process.argv[1]);
const texts = JSON.parse(process.argv[2]);
console.log(JSON.stringify(texts.map(t => { const q = QR.build(t); return {text: t, version: q.version, size: q.size, m: q.modules.map(r => r.map(v => v ? 1 : 0))}; })));
"""


@unittest.skipUnless(cv2 is not None and NODE, "needs opencv-python-headless, numpy and node")
class QrRoundTripTests(unittest.TestCase):
    """Generate QR codes with static/qr.js and read them back with a real decoder."""

    def decode(self, entry):
        m = np.array(entry["m"], dtype=np.uint8)
        scale, quiet = 10, 4
        n = entry["size"]
        img = np.full(((n + 2 * quiet) * scale,) * 2, 255, np.uint8)
        img[quiet * scale:(quiet + n) * scale, quiet * scale:(quiet + n) * scale] = np.kron(1 - m, np.ones((scale, scale), np.uint8)) * 255
        o, e = quiet * scale, n * scale
        corners = np.array([[[o, o], [o + e, o], [o + e, o + e], [o, o + e]]], dtype=np.float32)
        return cv2.QRCodeDetector().decode(img, corners)[0]   # exact corners: tests the encoder, not the finder search

    def test_codes_decode_to_the_original_text(self):
        rng = random.Random(1234)
        b32 = lambda n: "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(n))
        texts = ["a", "hello world", "0123456789", "Ünïcödé ✓"]
        texts += [b32(n) for n in (10, 25, 40, 60, 80, 100, 120, 140, 160, 180, 200)]
        for user in ("alice", "admin", "a.very-long_username.with.32chars.ok1"):
            texts.append(f"otpauth://totp/Homelab%20Auth:{user}?secret={b32(32)}&issuer=Homelab%20Auth")
        out = subprocess.run([NODE, "-e", JS, str(helpers.ROOT / "static" / "qr.js"), json.dumps(texts)],
                             capture_output=True, text=True, check=True).stdout
        entries = json.loads(out)
        self.assertEqual({e["version"] for e in entries} >= set(range(1, 11)), True, "all supported sizes exercised")
        for e in entries:
            self.assertEqual(self.decode(e), e["text"], f"version {e['version']}: {e['text'][:30]}")

    def test_too_long_text_is_rejected(self):
        proc = subprocess.run([NODE, "-e", JS, str(helpers.ROOT / "static" / "qr.js"), json.dumps(["x" * 400])],
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("too long", proc.stderr.lower())


if __name__ == "__main__":
    unittest.main()
