import base64
import re
import time
import unittest

import helpers
from helpers import app


class TotpTests(unittest.TestCase):
    SECRET = base64.b32encode(b"12345678901234567890").decode()

    def test_rfc6238_vectors(self):
        # RFC 6238 appendix B (SHA-1); the RFC lists 8 digits, we use the last 6.
        for t, expected in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                            (1234567890, "89005924"), (2000000000, "69279037")]:
            self.assertEqual(app.totp_at(self.SECRET, t // 30), expected[-6:], f"T={t}")

    def test_window_allows_one_step_of_drift_only(self):
        now = int(time.time() // 30)
        for offset, valid in [(-2, False), (-1, True), (0, True), (1, True), (2, False)]:
            got = app.verify_totp(self.SECRET, app.totp_at(self.SECRET, now + offset))
            self.assertEqual(got is not None, valid, f"offset {offset}")

    def test_a_code_cannot_be_replayed(self):
        now = int(time.time() // 30)
        code = app.totp_at(self.SECRET, now)
        step = app.verify_totp(self.SECRET, code, 0)
        self.assertEqual(step, now)
        self.assertIsNone(app.verify_totp(self.SECRET, code, step))        # same step again
        self.assertIsNone(app.verify_totp(self.SECRET, app.totp_at(self.SECRET, now - 1), step))  # older step

    def test_new_secrets_are_valid_base32_and_unique(self):
        secrets_ = {app.new_totp_secret() for _ in range(20)}
        self.assertEqual(len(secrets_), 20)
        for s in secrets_:
            self.assertEqual(len(s), 32)
            self.assertEqual(len(base64.b32decode(s)), 20)

    def test_code_normalisation(self):
        self.assertEqual(app.norm_code(" ABCDE-fghij "), "abcdefghij")
        self.assertEqual(app.norm_code("123 456"), "123456")
        self.assertEqual(app.norm_code(None), "")

    def test_recovery_codes(self):
        codes = app.new_recovery_codes()
        self.assertEqual(len(codes), 10)
        self.assertEqual(len(set(codes)), 10)
        for c in codes:
            self.assertRegex(c, r"^[a-z0-9]{5}-[a-z0-9]{5}$")
            self.assertTrue(set(c.replace("-", "")) <= set(app.RECOVERY_ALPHABET))


class PasswordTests(unittest.TestCase):
    def test_round_trip(self):
        h = app.hash_pw("correct horse")
        self.assertTrue(app.check_pw("correct horse", h))
        self.assertFalse(app.check_pw("wrong", h))
        self.assertFalse(app.check_pw("correct horse", "garbage"))

    def test_hashes_are_salted(self):
        self.assertNotEqual(app.hash_pw("same"), app.hash_pw("same"))


class RedirectTests(unittest.TestCase):
    """helpers sets PUBLIC_URL=https://auth.example.com and COOKIE_DOMAIN=example.com for this process."""

    def test_allowed(self):
        for url in ["https://auth.example.com/", "https://app.example.com/x?y=1", "http://a.b.example.com/",
                    "https://example.com/"]:
            self.assertEqual(app.safe_redirect(url), url, url)

    def test_rejected(self):
        for url in ["https://evil.com/", "https://example.com.evil.com/", "https://notexample.com/",
                    "https://app.example.com@evil.com/", "https://user:pw@app.example.com/",
                    "javascript:alert(1)", "//evil.com/x", "/relative", "", None, "ftp://app.example.com/"]:
            self.assertIsNone(app.safe_redirect(url), url)


class MiscTests(unittest.TestCase):
    def test_group_parsing(self):
        self.assertEqual(app.parse_groups("Media, family ,media"), "media,family")
        self.assertEqual(app.parse_groups(["a", "b"]), "a,b")
        for bad in ["bad group", "x" * 40, "a;b"]:
            with self.assertRaises(ValueError):
                app.parse_groups(bad)

    def test_header_values_cannot_inject_lines(self):
        self.assertNotIn("\n", app.hv("evil\r\nSet-Cookie: x=1"))
        self.assertNotIn("\r", app.hv("evil\r\nSet-Cookie: x=1"))

    def test_clean_strips_control_characters(self):
        self.assertEqual(app.clean("a\x00b\nc\x7f", 10), "abc")
        self.assertEqual(len(app.clean("x" * 100, 10)), 10)


if __name__ == "__main__":
    unittest.main()
