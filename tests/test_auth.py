import unittest

import helpers
from helpers import Client, Server, app, signed_in


class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server(TRUST_PROXY="true", APP_VERSION="1.2.3").start()
        cls.base = cls.srv.base
        cls.admin = signed_in(cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def new_user(self, name, password="hunter2hunter2", **extra):
        r = self.admin.post("/_auth/api/users", {"username": name, "password": password, **extra})
        self.assertEqual(r.status, 201, r.text)
        return name

    # ---- basics ----
    def test_root_redirects_to_ui(self):
        r = Client(self.base).get("/")
        self.assertEqual((r.status, r.headers["Location"]), (302, "/_auth/"))

    def test_static_files_and_security_headers(self):
        for path in ["/_auth/", "/_auth/app.js", "/_auth/qr.js", "/_auth/style.css", "/_auth/theme.js", "/_auth/favicon.svg"]:
            r = Client(self.base).get(path)
            self.assertEqual(r.status, 200, path)
            self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
            self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(Client(self.base).get("/_auth/nope").status, 404)

    def test_login_failures_do_not_reveal_which_part_was_wrong(self):
        a = Client(self.base).login("admin", "wrong-password")
        b = Client(self.base).login("no-such-user", "wrong-password")
        self.assertEqual((a.status, b.status), (401, 401))
        self.assertEqual(a.json, b.json)

    def test_login_cookie_flags(self):
        c = Client(self.base)
        r = c.login()
        cookie = r.headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertEqual(r.json["user"]["username"], "admin")

    def test_state_changing_requests_need_csrf_header(self):
        r = Client(self.base).post("/_auth/api/login", {"username": "admin", "password": "password123"}, csrf=False)
        self.assertEqual(r.status, 403)
        self.assertEqual(self.admin.delete("/_auth/api/audit", csrf=False).status, 403)

    def test_lockout_after_five_failures(self):
        c = Client(self.base)
        codes = [c.login("lockme", "x").status for _ in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)

    def test_version_only_for_signed_in_users(self):
        self.assertEqual(self.admin.get("/_auth/api/me").json["version"], "1.2.3")
        self.assertNotIn("1.2.3", Client(self.base).get("/_auth/healthz").text)
        self.assertNotIn("1.2.3", Client(self.base).get("/_auth/").text)
        self.assertEqual(Client(self.base).get("/_auth/api/me").status, 401)

    def test_logout_ends_the_session(self):
        c = signed_in(self.base)
        self.assertEqual(c.get("/_auth/api/me").status, 200)
        self.assertEqual(c.post("/_auth/api/logout").status, 200)
        self.assertEqual(c.get("/_auth/api/me").status, 401)

    def test_theme_is_saved_per_user(self):
        c = signed_in(self.base)
        self.assertEqual(c.post("/_auth/api/me/theme", {"theme": "dark"}).status, 200)
        self.assertEqual(c.get("/_auth/api/me").json["user"]["theme"], "dark")
        self.assertEqual(c.post("/_auth/api/me/theme", {"theme": "pink"}).status, 400)

    # ---- user management ----
    def test_user_lifecycle(self):
        self.new_user("lifecycle", groups="media, Family", email="l@example.com")
        users = {u["username"]: u for u in self.admin.get("/_auth/api/users").json["users"]}
        u = users["lifecycle"]
        self.assertEqual(u["groups"], ["media", "family"])
        self.assertFalse(u["is_admin"])
        self.assertFalse(u["totp_enabled"])
        self.assertEqual(self.admin.post("/_auth/api/users", {"username": "lifecycle", "password": "hunter2hunter2"}).status, 409)
        self.assertEqual(self.admin.patch(f"/_auth/api/users/{u['id']}", {"display_name": "Life", "is_admin": True}).status, 200)
        self.assertEqual(Client(self.base).login("lifecycle", "hunter2hunter2").status, 200)
        self.assertEqual(self.admin.delete(f"/_auth/api/users/{u['id']}").status, 200)
        self.assertEqual(Client(self.base).login("lifecycle", "hunter2hunter2").status, 401)

    def test_user_validation(self):
        bad = [{"username": "A B", "password": "hunter2hunter2"}, {"username": "x", "password": "hunter2hunter2"},
               {"username": "validname", "password": "short"},
               {"username": "validname", "password": "hunter2hunter2", "email": "not-an-email"},
               {"username": "validname", "password": "hunter2hunter2", "groups": "bad group!"}]
        for payload in bad:
            self.assertEqual(self.admin.post("/_auth/api/users", payload).status, 400, payload)

    def test_admin_cannot_lock_themselves_out(self):
        me = self.admin.get("/_auth/api/me").json["user"]["id"]
        self.assertEqual(self.admin.delete(f"/_auth/api/users/{me}").status, 400)
        self.assertEqual(self.admin.patch(f"/_auth/api/users/{me}", {"is_admin": False}).status, 400)
        self.assertEqual(self.admin.patch(f"/_auth/api/users/{me}", {"disabled": True}).status, 400)

    def test_regular_users_cannot_use_admin_apis(self):
        self.new_user("plainuser")
        c = signed_in(self.base, "plainuser", "hunter2hunter2")
        for method, path in [("GET", "/_auth/api/users"), ("GET", "/_auth/api/audit"), ("DELETE", "/_auth/api/audit"),
                             ("POST", "/_auth/api/users")]:
            self.assertEqual(c.request(method, path, {} if method == "POST" else None).status, 403, path)
        anon = Client(self.base)
        self.assertEqual(anon.get("/_auth/api/users").status, 401)

    def test_disabling_a_user_ends_their_sessions(self):
        self.new_user("disableme")
        c = signed_in(self.base, "disableme", "hunter2hunter2")
        uid = next(u["id"] for u in self.admin.get("/_auth/api/users").json["users"] if u["username"] == "disableme")
        self.admin.patch(f"/_auth/api/users/{uid}", {"disabled": True})
        self.assertEqual(c.get("/_auth/api/me").status, 401)
        self.assertEqual(Client(self.base).login("disableme", "hunter2hunter2").status, 401)

    def test_own_password_change(self):
        self.new_user("pwchange")
        a, b = signed_in(self.base, "pwchange", "hunter2hunter2"), signed_in(self.base, "pwchange", "hunter2hunter2")
        self.assertEqual(a.post("/_auth/api/me/password", {"current": "nope", "new": "another-pass-1"}).status, 400)
        self.assertEqual(a.post("/_auth/api/me/password", {"current": "hunter2hunter2", "new": "short"}).status, 400)
        self.assertEqual(a.post("/_auth/api/me/password", {"current": "hunter2hunter2", "new": "another-pass-1"}).status, 200)
        self.assertEqual(a.get("/_auth/api/me").status, 200)      # the session that changed it stays
        self.assertEqual(b.get("/_auth/api/me").status, 401)      # other sessions are signed out
        self.assertEqual(Client(self.base).login("pwchange", "another-pass-1").status, 200)

    def test_default_admin_is_flagged_until_password_changes(self):
        self.assertTrue(signed_in(self.base).get("/_auth/api/me").json["user"]["pw_default"])


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = Server(TRUST_PROXY="true").start()
        cls.admin = signed_in(cls.srv.base)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def entries(self, qs=""):
        return self.admin.get("/_auth/api/audit?limit=200" + qs).json["entries"]

    def test_failed_login_records_ip_user_and_reason(self):
        Client(self.srv.base).login("admin", "wrong", headers={"X-Forwarded-For": "202.202.202.202"})
        Client(self.srv.base).login("ghost", "wrong", headers={"X-Forwarded-For": "203.0.113.9"})
        e = [x for x in self.entries() if x["action"] == "login.failed"]
        self.assertTrue(any(x["actor"] == "admin" and x["ip"] == "202.202.202.202" and x["detail"] == "wrong password" for x in e))
        self.assertTrue(any(x["actor"] == "ghost" and x["ip"] == "203.0.113.9" and x["detail"] == "unknown user" for x in e))
        self.assertIn("Login failed from 202.202.202.202 for user admin", self.srv.logs())

    def test_events_are_recorded(self):
        self.admin.post("/_auth/api/users", {"username": "audited", "password": "hunter2hunter2"})
        uid = next(u["id"] for u in self.admin.get("/_auth/api/users").json["users"] if u["username"] == "audited")
        self.admin.patch(f"/_auth/api/users/{uid}", {"display_name": "Aud", "groups": "x", "disabled": True})
        self.admin.patch(f"/_auth/api/users/{uid}", {"display_name": "Aud"})           # no change: no entry
        self.admin.delete(f"/_auth/api/users/{uid}")
        e = self.entries("&q=audited")
        actions = [x["action"] for x in e]
        self.assertEqual(actions.count("user.create"), 1)
        self.assertEqual(actions.count("user.update"), 1)
        self.assertEqual(actions.count("user.delete"), 1)
        upd = next(x for x in e if x["action"] == "user.update")
        self.assertIn("display_name", upd["detail"])
        self.assertIn("disabled=yes", upd["detail"])
        self.assertNotIn("hunter2", str(e))                                          # never log secrets

    def test_filter_search_and_paging(self):
        for i in range(7):
            Client(self.srv.base).login(f"pager{i}", "x")
        failed = self.admin.get("/_auth/api/audit?filter=failed&q=pager&limit=3&offset=0").json
        self.assertEqual(failed["total"], 7)
        self.assertEqual(len(failed["entries"]), 3)
        last = self.admin.get("/_auth/api/audit?filter=failed&q=pager&limit=3&offset=6").json
        self.assertEqual(len(last["entries"]), 1)
        self.assertTrue(all(x["action"] in ("login.failed", "login.blocked") for x in failed["entries"]))
        # LIKE wildcards in the search box are matched literally
        self.assertEqual(self.admin.get("/_auth/api/audit?q=%25").json["total"], 0)
        self.assertEqual(self.admin.get("/_auth/api/audit?q=%27%20OR%201%3D1%20--").json["total"], 0)

    def test_clear_is_itself_recorded(self):
        Client(self.srv.base).login("tobecleared", "x")
        r = self.admin.delete("/_auth/api/audit")
        self.assertEqual(r.status, 200)
        left = self.entries()
        self.assertEqual([x["action"] for x in left], ["audit.clear"])
        self.assertIn("entries removed", left[0]["detail"])


if __name__ == "__main__":
    unittest.main()
