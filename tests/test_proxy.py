import http.client
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import helpers
from helpers import Client, Server, app, enroll_2fa, free_port, signed_in, step_now


class UpstreamHandler(BaseHTTPRequestHandler):
    """Stands in for the protected app."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0]
        if path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(3):
                data = f"data: {i}\n\n".encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()
                time.sleep(0.4)
            self.wfile.write(b"0\r\n\r\n")
        elif path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/landing?x=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/nocontent":
            self.send_response(204)
            self.end_headers()
        elif path == "/cookies":
            self.send_response(200)
            self.send_header("Set-Cookie", "a=1; Path=/")
            self.send_header("Set-Cookie", "b=2; Path=/")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        elif path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            self.send_response_only(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            while True:
                data = self.connection.recv(4096)
                if not data:
                    break
                self.connection.sendall(b"echo:" + data)
        else:
            out = json.dumps({"method": self.command, "path": self.path, "headers": dict(self.headers.items()),
                              "body": body.decode("latin-1"), "body_len": len(body)}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = handle_any


def start_upstream():
    up = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    up.daemon_threads = True
    threading.Thread(target=up.serve_forever, daemon=True).start()
    return up


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = start_upstream()
        cls.srv = Server(UPSTREAM_URL=f"http://127.0.0.1:{cls.up.server_port}", TRUST_PROXY="true").start()
        cls.base = cls.srv.base
        cls.c = signed_in(cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()
        cls.up.shutdown()
        cls.up.server_close()

    def cookie_header(self):
        return {"Cookie": "hl_session=" + self.c.cookie("hl_session")}

    # ---- the gate ----
    def test_visitors_get_the_login_page_at_any_url(self):
        r = Client(self.base).get("/some/deep/page?x=1", headers={"Accept": "text/html"})
        self.assertEqual(r.status, 200)
        self.assertIn("/_auth/app.js", r.text)

    def test_non_browser_requests_get_401(self):
        anon = Client(self.base)
        self.assertEqual(anon.get("/api/data").status, 401)
        self.assertEqual(anon.get("/api/data", headers={"Accept": "application/json"}).status, 401)
        self.assertEqual(anon.post("/anything", {"a": 1}).status, 401)

    def test_websocket_without_login_is_refused(self):
        s = socket.create_connection(("127.0.0.1", self.srv.port), timeout=5)
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        self.assertTrue(s.recv(100).startswith(b"HTTP/1.1 401"))
        s.close()

    def test_our_own_paths_are_never_forwarded(self):
        self.assertEqual(self.c.get("/_auth/definitely-missing").status, 404)   # answered by us, not the app

    # ---- forwarding ----
    def test_path_query_and_user_headers_reach_the_app(self):
        r = self.c.get("/hello/world?x=1&y=two").json
        self.assertEqual(r["path"], "/hello/world?x=1&y=two")
        h = {k.lower(): v for k, v in r["headers"].items()}
        self.assertEqual(h["remote-user"], "admin")
        self.assertEqual(h["x-forwarded-user"], "admin")
        self.assertEqual(h["remote-groups"], "")

    def test_client_supplied_identity_headers_are_stripped(self):
        spoof = {"Remote-User": "root", "Remote-Groups": "admins", "X-Forwarded-User": "root",
                 "X-Forwarded-Email": "root@evil", "Remote-Email": "root@evil"}
        h = {k.lower(): v for k, v in self.c.get("/x", headers=spoof).json["headers"].items()}
        self.assertEqual(h["remote-user"], "admin")
        self.assertEqual(h["remote-groups"], "")
        self.assertEqual(h["x-forwarded-user"], "admin")
        self.assertNotIn("root", json.dumps(h))

    def test_session_cookie_is_not_forwarded_but_other_cookies_are(self):
        r = self.c.get("/x", headers={"Cookie": "hl_session=" + self.c.cookie("hl_session") + "; app=1; hl_theme=dark"}).json
        cookie = {k.lower(): v for k, v in r["headers"].items()}.get("cookie", "")
        self.assertNotIn("hl_session", cookie)
        self.assertNotIn("hl_theme", cookie)
        self.assertEqual(cookie, "app=1")

    def test_client_ip_is_appended_to_x_forwarded_for(self):
        r = self.c.get("/x", headers={"X-Forwarded-For": "203.0.113.5"}).json
        h = {k.lower(): v for k, v in r["headers"].items()}
        self.assertEqual(h["x-forwarded-for"], "203.0.113.5, 127.0.0.1")

    def test_all_methods_and_bodies(self):
        for method in ["POST", "PUT", "PATCH", "DELETE"]:
            r = self.c.request(method, "/m", body=b"payload", headers={"Content-Type": "text/plain"}).json
            self.assertEqual((r["method"], r["body"]), (method, "payload"))

    def test_large_upload(self):
        r = self.c.post("/upload", body=b"x" * 3_000_000, headers={"Content-Type": "application/octet-stream"}, timeout=60).json
        self.assertEqual(r["body_len"], 3_000_000)

    def test_chunked_request_body(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        conn.putrequest("PUT", "/chunked")
        conn.putheader("Transfer-Encoding", "chunked")
        conn.putheader("Cookie", self.cookie_header()["Cookie"])
        conn.endheaders()
        conn.send(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
        r = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual((r["method"], r["body"]), ("PUT", "hello world"))

    def test_response_headers_and_status(self):
        r = self.c.get("/cookies")
        self.assertEqual(r.headers.get_all("Set-Cookie"), ["a=1; Path=/", "b=2; Path=/"])    # both kept
        self.assertEqual(self.c.get("/nocontent").status, 204)

    def test_redirects_to_the_internal_address_are_made_relative(self):
        r = self.c.get("/redirect")
        self.assertEqual((r.status, r.headers["Location"]), (302, "/landing?x=1"))

    def test_streaming_responses_arrive_progressively(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=20)
        t0 = time.time()
        conn.request("GET", "/stream", headers=self.cookie_header())
        resp = conn.getresponse()
        first = resp.read(8)
        t_first = time.time() - t0
        rest = resp.read()
        t_all = time.time() - t0
        conn.close()
        self.assertEqual(first + rest, b"data: 0\n\ndata: 1\n\ndata: 2\n\n")
        self.assertGreater(t_all - t_first, 0.5)            # the first chunk did not wait for the last

    def test_websocket_is_tunnelled(self):
        s = socket.create_connection(("127.0.0.1", self.srv.port), timeout=10)
        s.sendall(("GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                   "Sec-WebSocket-Key: abc\r\nCookie: " + self.cookie_header()["Cookie"] + "\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1024)
        self.assertTrue(head.startswith(b"HTTP/1.1 101"), head)
        s.sendall(b"ping")
        self.assertEqual(s.recv(100), b"echo:ping")
        s.close()

    def test_logout_blocks_the_app_again(self):
        c = signed_in(self.base)
        self.assertEqual(c.get("/x").status, 200)
        c.post("/_auth/api/logout")
        self.assertEqual(c.get("/x").status, 401)


class UpstreamDownTests(unittest.TestCase):
    def test_bad_gateway_when_the_app_is_unreachable(self):
        srv = Server(UPSTREAM_URL=f"http://127.0.0.1:{free_port()}").start()
        try:
            self.assertEqual(signed_in(srv.base).get("/anything").status, 502)
        finally:
            srv.stop()


class Require2faTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.up = start_upstream()
        cls.srv = Server(UPSTREAM_URL=f"http://127.0.0.1:{cls.up.server_port}", REQUIRE_2FA="true").start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()
        cls.up.shutdown()
        cls.up.server_close()

    def test_users_without_2fa_are_kept_out_of_the_app_until_they_enrol(self):
        c = signed_in(self.srv.base)
        r = c.get("/some/page", headers={"Accept": "text/html"})
        self.assertEqual((r.status, r.headers["Location"]), (302, "/_auth/"))
        self.assertEqual(c.get("/api/data").status, 403)
        self.assertEqual(c.get("/_auth/api/me").status, 200)                   # the portal itself stays reachable
        self.assertTrue(c.get("/_auth/api/me").json["require_2fa"])
        self.assertEqual(c.get("/_auth/verify?mode=401").status, 403)          # forward-auth mode too
        enroll_2fa(c)
        r = c.get("/some/page")
        self.assertEqual(r.status, 200)
        self.assertEqual(r.json["path"], "/some/page")


if __name__ == "__main__":
    unittest.main()
