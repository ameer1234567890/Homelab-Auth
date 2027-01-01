# Homelab Auth: login gate + reverse proxy

One container, one SQLite file. Visitors see a login page; once signed in, **every request
is proxied to the internal app you configure** (`UPSTREAM_URL`). The app itself is not
published to the host network, so the only way in is through the login.
Includes a user-management UI with a light/dark switch.

```
browser ──► auth :8080 ──(after login)──► app:80   (internal docker network only)
```

## Run
```bash
docker compose up -d
```
Open `http://<host>:8080`. Sign in with **admin / password123**, and you land in the app.
(The bundled `traefik/whoami` example just prints the headers it received.
Replace the `app` service with your own and set `UPSTREAM_URL`.)

Using your own compose file? Copy the `auth` service (it uses the published image `ameer1234567890/homelab-auth`),
make sure the app has **no `ports:`** mapping, and point `UPSTREAM_URL` at its service name and
container port, e.g. `http://jellyfin:8096`.

To build the image yourself instead, replace the `image:` line with `build: .` and run
`docker compose up -d --build`.

## Version
The footer of the `/_auth/` pages (after sign-in) shows the version. Images built by the GitHub workflow get it
from the git tag (`v1.2.3` shows `v1.2.3`; a manual run shows the tag you entered). Local builds show `dev`
unless you pass one: `docker build --build-arg VERSION=1.2.3 .` (or `build.args.VERSION` in compose).

## Releasing
Releases are automated by `.github/workflows/build.yml`:
```bash
git tag v1.2.3
git push origin v1.2.3
```
The workflow first runs the test suite (below), and only if it passes builds the multi-arch image, pushes `1.2.3` (and `latest`, for stable versions) to Docker Hub and
ghcr.io, then publishes a GitHub Release for the tag with the pull commands, the commits since the previous tag,
and a `docker-compose.yml` pinned to that version. Tags containing a dash (`v1.3.0-rc1`) become pre-releases and
don't move `latest`. Re-running the workflow is safe: an existing release is kept and only its assets refreshed.
You can also run the workflow manually to push a one-off image tag; that does not create a release.

## Tests
```bash
python -m unittest discover -s tests -v
```
Standard library only; it starts the app (and a stand-in upstream app) on free ports with temporary databases.
It covers sign-in and lockouts, user management, the audit log, 2FA (including replay and recovery codes), the
reverse proxy (header spoofing, streaming, WebSockets, redirects, large and chunked uploads, `REQUIRE_2FA`),
upgrading an old database, and the TOTP maths against the RFC 6238 vectors. The QR-code test reads the generated
codes back with a real decoder; it runs when `opencv-python-headless`, `numpy` and `node` are installed and is
skipped otherwise.

On GitHub, `.github/workflows/tests.yml` runs the suite on every push and pull request, plus a smoke test that
builds the Docker image, starts it on a root-owned data directory, signs in, and checks the version and file
ownership. `build.yml` calls the same workflow first: no image is pushed and no release is created unless it passes.

## Managing users / signing out
Everything of this service lives under **`/_auth/`** (that path is reserved, all other paths go to your app):
- `http://<host>:8080/_auth/` → user management (admins), change password, dark-mode switch, "Open app", sign out
- `http://<host>:8080/_auth/logout` → quick sign-out link

## What the app receives
Your app sees normal requests plus headers identifying the user (client-supplied copies are always stripped,
so they can't be spoofed): `Remote-User`, `Remote-Name`, `Remote-Email`, `Remote-Groups`
(also `X-Forwarded-User/-Email/-Groups`), and `X-Forwarded-For/-Proto/-Host`.
The session cookie is never forwarded to the app. Apps that support "trusted header / proxy auth"
(Grafana, Paperless, Navidrome, Gitea…) can log users in automatically with these.

Supported through the proxy: all HTTP methods, streaming/SSE, large uploads, WebSockets,
multiple `Set-Cookie`, and rewriting of absolute redirects that point at the upstream.

## Settings
| Var | Default | Purpose |
|---|---|---|
| `UPSTREAM_URL` | `http://app:80` | Internal app to proxy to (may include a path prefix; https allowed) |
| `PRESERVE_HOST` | `true` | Forward the browser's `Host` header (set `false` if the app needs its own hostname) |
| `UPSTREAM_INSECURE_TLS` | `false` | Accept self-signed certs on an https upstream |
| `UPSTREAM_TIMEOUT` | `600` | Seconds of upstream silence before giving up |
| `ADMIN_USER` / `ADMIN_PASSWORD` | `admin` / `password123` | First-run admin only (empty DB) |
| `COOKIE_SECURE` | `false` | `true` when served over HTTPS |
| `TRUST_PROXY` | `false` | `true` if another proxy (Caddy/Traefik/NPM) is in front of this container |
| `SESSION_HOURS` | `168` | Session lifetime |
| `AUDIT_MAX_ROWS` | `50000` | Audit entries kept; the oldest are pruned beyond this |
| `REQUIRE_2FA` | `false` | `true` = users without 2FA can only reach `/_auth/` (to set it up), not your app |
| `TOTP_ISSUER` | `Homelab Auth` | Name shown in the authenticator app |
| `PUBLIC_URL`, `COOKIE_DOMAIN` | empty | Only for forward-auth mode below |

If you put TLS termination in front (recommended for anything beyond your LAN), point it at
this container's port 8080, set `COOKIE_SECURE=true` and `TRUST_PROXY=true`.

## Two-factor authentication (TOTP)
Every user can turn on 2FA under **My account → Two-factor authentication** (works with Aegis, Google
Authenticator, Authy, 1Password, Bitwarden, …). Turning it on asks for your password, shows a QR code
(plus a manual key), requires one valid code to confirm, then shows **10 one-time recovery codes** once.
- Sign-in becomes two steps: password, then a 6-digit code **or** a recovery code. No session exists until both pass.
- Codes are standard RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step for clock drift). A code can't be reused.
- Guessing is limited: 5 tries per sign-in attempt, a 1-minute lock per IP+user, and a 5-minute lock per account after 10 bad codes.
- Turning 2FA off or generating new recovery codes needs your password **and** a valid code. Enabling it signs out your other sessions.
- Admin: the Users table shows a **2FA** badge; in *Edit user* tick **Reset two-factor authentication** if someone loses their device and recovery codes (this signs them out).
- Set `REQUIRE_2FA=true` to force everyone to enrol before they can reach the app.
- Lost your own device *and* recovery codes, and you're the only admin? Stop the container and run
  `sqlite3 data/auth.db "UPDATE users SET totp_enabled=0, totp_secret='' WHERE username='admin'"`
  (on the volume's `auth.db`), or delete the volume to start over.
- Enrollment, disable, reset and 2FA failures all appear in the audit log.

## Audit log
Admins get an **Audit log** card at `/_auth/` (stored in the same SQLite file). It records time, event, user,
target, IP address and details for: successful and failed sign-ins (with the reason: unknown user / wrong
password / account disabled), lockouts, sign-outs, password changes, and user create / update / delete
(which fields changed, never the values or passwords). Filter by event type, search by IP/user/details,
and page through entries. **Clear logs** wipes the table; the clearing itself is logged as the first new entry.
Failed logins are also written to the container log (`docker compose logs auth`).
Behind another reverse proxy, set `TRUST_PROXY=true` so the real client IP is recorded.

## Dark mode
The theme switch is remembered in the browser (localStorage + a 1-year cookie, so the login
page uses it too) **and** saved to your user account, so it follows you across devices.

## Optional: forward-auth mode (no `UPSTREAM_URL`)
Leave `UPSTREAM_URL` empty and use this as an auth endpoint for Caddy/Traefik/nginx instead:
`/_auth/verify` returns `200` + `Remote-*` headers when signed in, otherwise redirects to
`PUBLIC_URL/_auth/?rd=…` (or `401` with `?mode=401`). Add `?group=media` to require a group.
Set `PUBLIC_URL` (e.g. `https://auth.home.example.com`) and `COOKIE_DOMAIN` (`home.example.com`).
```
# Caddy
forward_auth homelab-auth:8080 {
    uri /_auth/verify
    copy_headers Remote-User Remote-Name Remote-Email Remote-Groups
}
```

## Security notes
- scrypt password hashes; random session tokens (only hashes stored); HttpOnly + SameSite=Lax cookie.
- Login throttling (5 failures → 1 min), CSRF header on API writes, strict CSP on the admin UI,
  redirects limited to your own domain. Disabling/deleting a user, or changing their password, signs them out.
- Everything unauthenticated gets only the login page (browsers) or `401` (API calls, WebSockets).
- TOTP secrets are stored in the database (needed to verify codes), so protect backups of `auth.db` like you would a password file.
- Not included: OIDC/SAML/LDAP, passkeys/WebAuthn, email password reset.
- Don't expose on the internet over plain HTTP, and change `password123`.

## Backup
```bash
docker compose cp auth:/data/auth.db ./auth-backup.db
```
Never run `docker compose down -v` unless you want to wipe all users.

## License
MIT. See [LICENSE](LICENSE).
