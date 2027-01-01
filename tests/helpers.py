"""Shared test helpers. Standard library only."""
import http.cookiejar
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Servers started by the tests must not inherit these; remember the clean environment first.
_APP_KEYS = {"DB_PATH", "PORT", "ADMIN_USER", "ADMIN_PASSWORD", "PUBLIC_URL", "COOKIE_DOMAIN", "COOKIE_SECURE",
             "SESSION_HOURS", "TRUST_PROXY", "UPSTREAM_URL", "UPSTREAM_TIMEOUT", "UPSTREAM_INSECURE_TLS",
             "PRESERVE_HOST", "AUDIT_MAX_ROWS", "REQUIRE_2FA", "TOTP_ISSUER", "APP_VERSION"}
_CLEAN_ENV = {k: v for k, v in os.environ.items() if k not in _APP_KEYS}

# Importing app.py as a library (for its pure functions). It reads its settings at import time.
os.environ["DB_PATH"] = str(Path(tempfile.gettempdir()) / "homelab-auth-unit-tests-never-created.db")
os.environ["PUBLIC_URL"] = "https://auth.example.com"
os.environ["COOKIE_DOMAIN"] = "example.com"
import app  # noqa: E402


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def step_now():
    return int(time.time() // 30)


class Server:
    """Runs app.py in a subprocess with its own temporary database."""

    def __init__(self, **env):
        self.env = {k: str(v) for k, v in env.items()}
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o755)  # when tests run as root the app drops to uid 10001 and must be able to enter
        self.port = free_port()
        self.db_path = os.path.join(self.tmp.name, "data", "auth.db")
        self.log = open(os.path.join(self.tmp.name, "server.log"), "w+")
        self.proc = None

    @property
    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def start(self):
        env = dict(_CLEAN_ENV, DB_PATH=self.db_path, PORT=str(self.port), **self.env)
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "app.py")], cwd=str(ROOT), env=env,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                urllib.request.urlopen(self.base + "/_auth/healthz", timeout=1).read()
                return self
            except OSError:
                if self.proc.poll() is not None:
                    raise RuntimeError("server exited early:\n" + self.logs())
                time.sleep(0.1)
        raise RuntimeError("server did not start:\n" + self.logs())

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.log.close()
        self.tmp.cleanup()

    def logs(self):
        self.log.flush()
        with open(self.log.name) as f:
            return f.read()

    def sql(self, query, *args):
        con = sqlite3.connect(self.db_path)
        try:
            rows = con.execute(query, args).fetchall()
            con.commit()
            return rows
        finally:
            con.close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Response:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    @property
    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Client:
    """A tiny browser: keeps cookies, never follows redirects."""

    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)

    def request(self, method, path, data=None, headers=None, body=None, csrf=True, timeout=20):
        h = {}
        if csrf:
            h["X-Requested-With"] = "fetch"
        if data is not None:
            body = json.dumps(data).encode()
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, body, h, method=method)
        try:
            r = self.opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            r = e
        return Response(r.code if isinstance(r, urllib.error.HTTPError) else r.status, r.headers, r.read())

    def get(self, path, **kw): return self.request("GET", path, **kw)
    def post(self, path, data=None, **kw): return self.request("POST", path, data, **kw)
    def patch(self, path, data=None, **kw): return self.request("PATCH", path, data, **kw)
    def delete(self, path, **kw): return self.request("DELETE", path, **kw)

    def cookie(self, name):
        return next((c.value for c in self.jar if c.name == name), None)

    def has_session(self):
        return self.cookie("hl_session") is not None

    def login(self, user="admin", password="password123", headers=None, **extra):
        return self.post("/_auth/api/login", {"username": user, "password": password, **extra}, headers=headers)

    def login_2fa(self, mfa_token, code):
        return self.post("/_auth/api/login/2fa", {"mfa_token": mfa_token, "code": code})


def signed_in(base, user="admin", password="password123"):
    c = Client(base)
    r = c.login(user, password)
    assert r.status == 200 and c.has_session(), r.text
    return c


def enroll_2fa(client, password="password123"):
    """Turns on 2FA for the signed-in client. Returns (secret, recovery_codes)."""
    secret = client.post("/_auth/api/me/2fa/setup", {"password": password}).json["secret"]
    r = client.post("/_auth/api/me/2fa/enable", {"code": app.totp_at(secret, step_now())})
    assert r.status == 200, r.text
    return secret, r.json["recovery_codes"]
