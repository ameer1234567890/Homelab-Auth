import os
import sqlite3
import unittest

import helpers
from helpers import Client, Server, app, enroll_2fa, signed_in

LEGACY_SCHEMA = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '', password_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0, groups TEXT NOT NULL DEFAULT '', pw_default INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, last_login INTEGER);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
"""  # the very first release: no theme, no audit log, no 2FA


class UpgradeTests(unittest.TestCase):
    def test_database_from_an_older_version_is_upgraded_in_place(self):
        srv = Server()
        try:
            os.makedirs(os.path.dirname(srv.db_path))
            con = sqlite3.connect(srv.db_path)
            con.executescript(LEGACY_SCHEMA)
            con.execute("INSERT INTO users(username,display_name,password_hash,is_admin,groups,created_at) VALUES(?,?,?,?,?,1)",
                        ("legacy", "Legacy Admin", app.hash_pw("old-password-1"), 1, "media"))
            con.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,1)", ("plain", app.hash_pw("old-password-2")))
            con.commit()
            con.close()
            srv.start()

            cols = {r[1] for r in srv.sql("PRAGMA table_info(users)")}
            self.assertTrue({"theme", "totp_secret", "totp_pending", "totp_enabled", "totp_last_step"} <= cols)
            tables = {r[0] for r in srv.sql("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"audit_log", "recovery_codes"} <= tables)

            admin = signed_in(srv.base, "legacy", "old-password-1")            # existing accounts still work
            users = {u["username"]: u for u in admin.get("/_auth/api/users").json["users"]}
            self.assertEqual(set(users), {"legacy", "plain"})                   # no default admin was invented
            self.assertEqual(users["legacy"]["groups"], ["media"])
            self.assertFalse(users["legacy"]["totp_enabled"])
            self.assertEqual(Client(srv.base).login("plain", "old-password-2").status, 200)

            enroll_2fa(admin, "old-password-1")                                 # new features work on the old data
            self.assertTrue(admin.get("/_auth/api/me").json["user"]["totp_enabled"])
            self.assertTrue(admin.get("/_auth/api/audit").json["total"] >= 1)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
