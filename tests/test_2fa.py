import unittest

import helpers
from helpers import Client, Server, app, enroll_2fa, signed_in, step_now


class TwoFactorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server().start()
        cls.base = cls.srv.base
        cls.admin = signed_in(cls.base)
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def make_user(self, enrolled=True):
        """A fresh user (and a signed-in client for them), optionally with 2FA already on."""
        TwoFactorTests.n += 1
        name = f"user{self.n}"
        self.assertEqual(self.admin.post("/_auth/api/users", {"username": name, "password": "hunter2hunter2"}).status, 201)
        c = signed_in(self.base, name, "hunter2hunter2")
        secret, codes = enroll_2fa(c, "hunter2hunter2") if enrolled else (None, None)
        return name, c, secret, codes

    def first_step(self, name):
        """Password accepted -> (mfa_token) and no session yet."""
        c = Client(self.base)
        r = c.login(name, "hunter2hunter2")
        self.assertEqual(r.status, 200)
        self.assertTrue(r.json["mfa_required"])
        self.assertNotIn("user", r.json)
        self.assertFalse(c.has_session())
        return c, r.json["mfa_token"]

    def forget_last_step(self, name):
        self.srv.sql("UPDATE users SET totp_last_step=0 WHERE username=?", name)

    # ---- enrolment ----
    def test_setup_needs_the_password_and_returns_an_otpauth_uri(self):
        _, c, _, _ = self.make_user(enrolled=False)
        self.assertEqual(c.post("/_auth/api/me/2fa/setup", {"password": "wrong"}).status, 400)
        r = c.post("/_auth/api/me/2fa/setup", {"password": "hunter2hunter2"}).json
        self.assertEqual(len(r["secret"]), 32)
        self.assertTrue(r["uri"].startswith("otpauth://totp/Homelab%20Auth:user"))
        self.assertIn("secret=" + r["secret"], r["uri"])
        self.assertIn("issuer=Homelab%20Auth", r["uri"])

    def test_enable_requires_a_valid_code_and_not_a_guess(self):
        _, c, _, _ = self.make_user(enrolled=False)
        secret = c.post("/_auth/api/me/2fa/setup", {"password": "hunter2hunter2"}).json["secret"]
        self.assertEqual(c.post("/_auth/api/me/2fa/enable", {"code": "000000"}).status, 400)
        self.assertEqual(c.post("/_auth/api/me/2fa/enable", {"code": ""}).status, 400)
        self.assertFalse(c.get("/_auth/api/me").json["user"]["totp_enabled"])
        r = c.post("/_auth/api/me/2fa/enable", {"code": app.totp_at(secret, step_now())})
        self.assertEqual(r.status, 200)
        self.assertEqual(len(r.json["recovery_codes"]), 10)
        me = c.get("/_auth/api/me").json
        self.assertTrue(me["user"]["totp_enabled"])
        self.assertEqual(me["recovery_remaining"], 10)

    def test_enable_without_setup_fails(self):
        _, c, _, _ = self.make_user(enrolled=False)
        self.assertEqual(c.post("/_auth/api/me/2fa/enable", {"code": "123456"}).status, 400)

    def test_enabling_signs_out_other_sessions(self):
        name, c, _, _ = self.make_user(enrolled=False)
        other = signed_in(self.base, name, "hunter2hunter2")
        enroll_2fa(c, "hunter2hunter2")
        self.assertEqual(c.get("/_auth/api/me").status, 200)
        self.assertEqual(other.get("/_auth/api/me").status, 401)

    # ---- signing in ----
    def test_password_alone_is_not_enough(self):
        name, _, secret, _ = self.make_user()
        c, token = self.first_step(name)
        self.assertEqual(c.get("/_auth/api/me").status, 401)
        self.assertEqual(c.login_2fa(token, "123456").status, 401)
        self.assertFalse(c.has_session())

    def test_correct_code_completes_login_once(self):
        name, _, secret, _ = self.make_user()
        c, token = self.first_step(name)
        r = c.login_2fa(token, app.totp_at(secret, step_now() + 1))     # enrolment used this step already
        self.assertEqual(r.status, 200, r.text)
        self.assertTrue(c.has_session())
        self.assertEqual(c.get("/_auth/api/me").json["user"]["username"], name)
        self.assertEqual(Client(self.base).login_2fa(token, app.totp_at(secret, step_now() + 1)).status, 401)  # token is single use

    def test_a_used_code_cannot_be_replayed(self):
        name, _, secret, _ = self.make_user()
        used = self.srv.sql("SELECT totp_last_step FROM users WHERE username=?", name)[0][0]   # step consumed by enrolment
        _, token = self.first_step(name)
        self.assertEqual(Client(self.base).login_2fa(token, app.totp_at(secret, used)).status, 401)

    def test_codes_with_spaces_are_accepted(self):
        name, _, secret, _ = self.make_user()
        c, token = self.first_step(name)
        code = app.totp_at(secret, step_now() + 1)
        self.assertEqual(c.login_2fa(token, code[:3] + " " + code[3:]).status, 200)

    def test_bogus_or_expired_tokens_are_rejected(self):
        self.assertEqual(Client(self.base).login_2fa("bogus", "123456").status, 401)
        self.assertEqual(Client(self.base).login_2fa("", "").status, 401)

    def test_recovery_code_works_once_and_in_any_case(self):
        name, _, secret, codes = self.make_user()
        c, token = self.first_step(name)
        self.assertEqual(c.login_2fa(token, codes[0].upper()).status, 200)
        _, token2 = self.first_step(name)
        self.assertEqual(Client(self.base).login_2fa(token2, codes[0]).status, 401)
        self.assertEqual(c.get("/_auth/api/me").json["recovery_remaining"], 9)

    def test_guessing_is_limited(self):
        name, _, secret, _ = self.make_user()
        self.forget_last_step(name)
        c, token = self.first_step(name)
        statuses = [c.login_2fa(token, f"{i:06d}").status for i in range(7)]
        self.assertNotIn(200, statuses)
        self.assertIn(429, statuses)                                     # locked out
        self.assertEqual(c.login_2fa(token, app.totp_at(secret, step_now())).status, 429)  # even with the right code

    def test_failures_are_audited_with_reason(self):
        name, _, secret, codes = self.make_user()
        c, token = self.first_step(name)
        c.login_2fa(token, "999999")
        self.forget_last_step(name)
        self.assertEqual(c.login_2fa(token, codes[1]).status, 200)
        e = self.admin.get(f"/_auth/api/audit?limit=50&q={name}").json["entries"]
        self.assertTrue(any(x["action"] == "login.failed" and x["detail"] == "wrong 2FA code" for x in e))
        self.assertTrue(any(x["action"] == "login.success" and x["detail"] == "with recovery code" for x in e))
        self.assertTrue(any(x["action"] == "2fa.enable" for x in e))

    # ---- turning off / regenerating ----
    def test_disable_needs_password_and_a_code(self):
        name, c, secret, codes = self.make_user()
        self.forget_last_step(name)
        good = app.totp_at(secret, step_now())
        self.assertEqual(c.post("/_auth/api/me/2fa/disable", {"password": "nope", "code": good}).status, 400)
        self.assertEqual(c.post("/_auth/api/me/2fa/disable", {"password": "hunter2hunter2", "code": "111111"}).status, 400)
        self.assertTrue(c.get("/_auth/api/me").json["user"]["totp_enabled"])
        self.assertEqual(c.post("/_auth/api/me/2fa/disable", {"password": "hunter2hunter2", "code": good}).status, 200)
        me = c.get("/_auth/api/me").json
        self.assertFalse(me["user"]["totp_enabled"])
        self.assertEqual(me["recovery_remaining"], 0)
        self.assertEqual(Client(self.base).login(name, "hunter2hunter2").json["user"]["username"], name)  # password only again
        self.assertEqual(self.srv.sql("SELECT totp_secret FROM users WHERE username=?", name)[0][0], "")

    def test_regenerating_recovery_codes_replaces_the_old_ones(self):
        name, c, secret, codes = self.make_user()
        r = c.post("/_auth/api/me/2fa/recovery", {"password": "hunter2hunter2", "code": codes[0]})
        self.assertEqual(r.status, 200)
        new = r.json["recovery_codes"]
        self.assertEqual(len(new), 10)
        self.assertFalse(set(new) & set(codes))
        _, token = self.first_step(name)
        self.assertEqual(Client(self.base).login_2fa(token, codes[1]).status, 401)   # old code is dead
        self.assertEqual(c.post("/_auth/api/me/2fa/recovery", {"password": "wrong", "code": new[0]}).status, 400)

    def test_cannot_enable_twice_or_disable_when_off(self):
        _, c, _, _ = self.make_user()
        self.assertEqual(c.post("/_auth/api/me/2fa/setup", {"password": "hunter2hunter2"}).status, 400)
        _, c2, _, _ = self.make_user(enrolled=False)
        self.assertEqual(c2.post("/_auth/api/me/2fa/disable", {"password": "hunter2hunter2", "code": "123456"}).status, 400)

    def test_twofa_endpoints_require_sign_in_and_csrf(self):
        self.assertEqual(Client(self.base).post("/_auth/api/me/2fa/setup", {"password": "x"}).status, 401)
        _, c, _, _ = self.make_user(enrolled=False)
        self.assertEqual(c.post("/_auth/api/me/2fa/setup", {"password": "hunter2hunter2"}, csrf=False).status, 403)

    # ---- admin ----
    def test_admin_can_reset_someone_elses_2fa(self):
        name, victim, _, _ = self.make_user()
        uid = next(u["id"] for u in self.admin.get("/_auth/api/users").json["users"] if u["username"] == name)
        self.assertTrue(next(u for u in self.admin.get("/_auth/api/users").json["users"] if u["id"] == uid)["totp_enabled"])
        self.assertEqual(self.admin.patch(f"/_auth/api/users/{uid}", {"reset_2fa": True}).status, 200)
        self.assertFalse(next(u for u in self.admin.get("/_auth/api/users").json["users"] if u["id"] == uid)["totp_enabled"])
        self.assertEqual(victim.get("/_auth/api/me").status, 401)                       # signed out
        self.assertEqual(self.srv.sql("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?", uid)[0][0], 0)
        self.assertEqual(Client(self.base).login(name, "hunter2hunter2").json["user"]["username"], name)
        e = self.admin.get(f"/_auth/api/audit?q={name}").json["entries"]
        self.assertTrue(any("2fa reset" in x["detail"] for x in e))

    def test_deleting_a_user_removes_their_recovery_codes(self):
        name, _, _, _ = self.make_user()
        uid = self.srv.sql("SELECT id FROM users WHERE username=?", name)[0][0]
        self.assertEqual(self.srv.sql("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?", uid)[0][0], 10)
        self.admin.delete(f"/_auth/api/users/{uid}")
        self.assertEqual(self.srv.sql("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?", uid)[0][0], 0)


class AdminSelfResetTests(unittest.TestCase):
    def test_admin_with_2fa_cannot_reset_own_2fa_via_admin_api(self):
        srv = Server().start()
        try:
            admin = signed_in(srv.base)
            enroll_2fa(admin)
            me = admin.get("/_auth/api/me").json["user"]
            r = admin.patch(f"/_auth/api/users/{me['id']}", {"reset_2fa": True})
            self.assertEqual(r.status, 400)
            self.assertTrue(admin.get("/_auth/api/me").json["user"]["totp_enabled"])
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
