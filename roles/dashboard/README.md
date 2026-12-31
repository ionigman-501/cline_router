# RouterDash — LAN-only router dashboard (self-contained role)

Mantine (React) SPA + FastAPI backend for controlling the router from a
browser. Everything for the dashboard lives in this role: app source under
`app/`, deployment logic under `tasks/`, and its own tunables in
`defaults/main.yml` (override in `group_vars/routers/main.yml` only if needed).

**Security model:** bound to the LAN IP only (never WAN), HTTPS via a
private on-box CA, mandatory TOTP 2FA with backup codes, argon2id password
hashing, server-side sessions in SQLite, login rate limiting, audit log,
hardened systemd unit, and a narrow sudoers rule for the tools it wraps.

## Layout

```
roles/dashboard/
├── defaults/main.yml        # all tunables (port 8443, paths, TTLs, cert lifetimes)
├── handlers/main.yml
├── tasks/
│   ├── main.yml
│   ├── certificates.yml     # private LAN CA + server cert (openssl, idempotent)
│   ├── app.yml              # user, dirs, venv, backend code, SPA build, secret key, sudoers
│   └── service.yml          # env file, systemd unit, enable+start
├── templates/
│   ├── openssl-server.cnf.j2
│   ├── routerdash.env.j2
│   ├── routerdash.service.j2
│   └── sudoers_routerdash.j2
└── app/                     # application source (self-contained project)
    ├── build.sh             # build SPA on control node -> files/www (gitignored)
    ├── backend/             # FastAPI app (routerdash package + requirements.txt)
    └── frontend/            # Vite + React + Mantine SPA
```

Runtime layout on the router:

| Path | Contents |
|---|---|
| `/opt/routerdash/app` | backend code (root-owned, read-only to the service) |
| `/opt/routerdash/venv` | Python venv |
| `/opt/routerdash/www` | built SPA |
| `/etc/routerdash/` | `routerdash.env`, `secret_key`, `certs/` (CA + server cert) |
| `/var/lib/routerdash/routerdash.db` | users, sessions, challenges, backup codes, passkeys, audit log, lease history |
| `/etc/sudoers.d/routerdash` | narrow rules: `wan_block`, `port_forward`, `protective_shell`, `systemctl reboot`, `wg show wg0 dump/pubkey`, exact-path `cat` of the BIND zone files (all as root); `dhcp-leases --list/--show-reservations/--expire/--reserve/--unreserve` as `_kea` |

## Build + deploy

The SPA is built on the control node (Node.js >= 20, verified with 22 LTS);
the router never needs Node. From the repo root:

```bash
roles/dashboard/app/build.sh                 # npm ci + vite build -> roles/dashboard/files/www/
ansible-playbook site.yml --tags dashboard   # deploy + (re)start
```

`package-lock.json` is committed so `build.sh` uses reproducible `npm ci`
installs; `files/www/` is a gitignored build artifact. The vite build
splits vendors (react / mantine / charts) so every chunk stays small and
caches independently. The role fails with instructions if `files/www/` is
missing.

## First-run bootstrap (create the admin)

```bash
ssh <router>
sudo -u routerdash sh -c 'cd /opt/routerdash/app && /opt/routerdash/venv/bin/python -m routerdash.manage create-admin <username>'
```

Then browse to `https://router.bigblack.lan:8443/` (or `https://192.168.1.1:8443/`),
sign in, and complete the forced 2FA enrollment (QR + backup codes).

Other management commands: `passwd`, `reset-2fa`, `revoke-sessions`,
`list-users` (same invocation pattern).

## Trusting the certificate

The role generates a private CA in `/etc/routerdash/certs/` (`ca.key` never
leaves the router). Copy `ca.crt` to your clients and install it into the
OS/browser trust store, e.g.:

```bash
scp <router>:/tmp/ca.crt .        # or: sudo cat ... > ca.crt over ssh
# Debian/Ubuntu client:
sudo cp ca.crt /usr/local/share/ca-certificates/routerdash-ca.crt && sudo update-ca-certificates
```

The server cert covers `router.bigblack.lan` (DNS) and `192.168.1.1` (IP),
so both URLs validate once the CA is trusted. Rotation: delete
`server.key`/`server.crt` on the router and re-run the role.

> **HSTS caveat:** the app sends `Strict-Transport-Security` (1 year by
> default). That is correct for HTTPS-required, but it means a browser
> that trusts the current CA will *hard-fail* if the CA is ever replaced
> with one the client doesn't trust (no click-through warning until HSTS
> expires). When rotating the CA, install the new `ca.crt` on clients
> **before** the old cert/HSTS window lapses — or temporarily set
> `dashboard_hsts_max_age: 0` and re-apply.
>
> Passkeys bind to `rp_id` = `router.bigblack.lan`: they work via the DNS
> name but not via `https://192.168.1.1:8443/` (WebAuthn origin rule).
> TOTP always works on both.

## Firewall / network

- uvicorn binds **only** `dashboard_bind_address` (LAN IP, default
  `{{ lan_ip }}`).
- `firewall_lan_tcp_allowed: [8443]` in `group_vars/routers/main.yml` opens the
  port on LAN input; the drop-default firewall keeps it off the WAN. If you
  change `dashboard_port`, update that list too.

## Backups

Back up `/var/lib/routerdash/routerdash.db` (users, sessions, audit log,
lease history) and `/etc/routerdash/` (app secret key, CA + server certs).
Failure modes if lost:

- `secret_key`: stored TOTP secrets become undecryptable — run
  `manage reset-2fa <user>` per account and re-enroll.
- `certs/ca.key`: the CA cannot sign new server certs — delete `certs/`,
  re-run the role, re-trust the new `ca.crt` on clients.
- `routerdash.db`: recreate the admin with `manage create-admin`.

## Development

```bash
cd roles/dashboard/app/frontend
npm install
npm run dev          # vite dev server, /api proxied to https://192.168.1.1:8443
```

Backend tests (no pytest needed — fake tool scripts are created in a temp
dir and the sudo argv is recorded/asserted):

```bash
cd roles/dashboard/app/backend
pip install -r requirements.txt httpx
python3 tests/test_routerdash.py     # parsers, auth flow, all mutations, audit
```

## Status / roadmap

Implemented:

- TLS (private LAN CA) + LAN-only binding, hardened systemd unit.
- Auth: argon2id passwords, mandatory TOTP 2FA with one-time backup codes,
  server-side sessions (idle + absolute expiry), login rate limiting
  (shared with step-up re-auth), timing-equalized unknown-user logins
  (anti user-enumeration), CSRF origin check, security headers/CSP, audit
  log, forced first-login enrollment, `manage` CLI (`create-admin`,
  `passwd`, `reset-2fa` — which also revokes sessions, `revoke-sessions`,
  `list-users`).
- Read-only APIs + SPA pages (nav layout):
  - `GET /api/system` — hostname, uptime, load, memory, interfaces
    (`ip -j` + `/proc/net/dev`), chrony tracking (best-effort)
  - `GET /api/dhcp/leases`, `GET /api/dhcp/reservations` — via
    `sudo -u _kea dhcp-leases` (fixed argv, parsed table output)
  - `GET /api/firewall` — kill-switch state (`protective_shell status`),
    WAN blocklist + port forwards (parsed from their world-readable state
    files; no sudo needed for reads)
  - `GET /api/wireguard` — peers via `sudo wg show wg0 dump` (tab-separated
    parse; the server private key line is never returned)
  - SPA: Overview / DHCP / Firewall / VPN pages with auto-refresh.
- Mutating APIs + SPA controls (all require a full 2FA'd session, strict
  input validation, fixed argv through narrow sudoers rules, audited):
  - `POST /api/firewall/kill-switch` — protective_shell on/off; requires
    **step-up re-auth** (password + live TOTP/backup code, shares the
    login rate limiter) and a confirm modal in the UI
  - `POST /api/firewall/blocklist` — `wan_block add/remove` (IP/CIDR
    validated + normalized, notes stripped of control chars)
  - `POST /api/firewall/port-forwards` — `port_forward add/delete`
    (target port defaults to the forward port)
  - `POST /api/dhcp/leases/expire` — `dhcp-leases --expire` (IP or MAC)
  - `POST /api/dhcp/reservations` — `dhcp-leases --reserve/--unreserve`
    (name charset mirrors the tool's `sanitize_name`)
  - `POST /api/system/reboot` — `systemctl reboot` after a short delay
    (so the response reaches the browser); step-up protected, audited
    *before* firing; Settings page "Danger zone" card.
  - Tool rejections map to 409, missing tools to 503; SPA: add/remove
    forms with confirm modals and toast feedback.
- Observability:
  - `GET /api/system/throughput` — server-side sampler thread (5 s
    interval, 1 h ring buffer over `/proc/net/dev` counters) returns
    per-interface bytes/s rates; Overview page renders a live
    `@mantine/charts` LineChart (↓/↑ per interface, `lo` excluded).
  - `GET /api/audit?limit=N` — newest-first audit trail (logins, 2FA
    steps, step-up failures, every mutation with acting user + source
    IP); dedicated Audit page with color-coded action badges.
  - `GET /api/audit.csv` — the same trail as a CSV download (Export
    button on the Audit page).
  - `GET /api/dns` — read-only view of the BIND forward/reverse zones
    managed by the `dhcp_dns` role: serial + records (pragmatic zone
    parser handling `$TTL`, parenthesized multi-line SOA, `@`/relative
    names and numeric reverse-zone owners). Zone files are `0640
    root:bind`, so reads go through exact-path `sudo /bin/cat` rules —
    the sudoers entry, not the app, is the security boundary. Disabled
    automatically when the `dhcp_dns` vars are absent; DNS page in the
    nav.
  - `GET /api/services` — `systemctl is-active` health strip on the
    Overview page for the units in `dashboard_services` (bind9,
    kea-dhcp4-server, nftables, chrony, ssh, wg-quick@wg0 by default);
    unprivileged, unit names allowlisted against shell metacharacters.
- Account self-service (Settings page, all audited):
  - `POST /api/account/password` — change own password (min 10 chars,
    current password required); revokes all other sessions.
  - `POST /api/account/2fa/reset` — clears TOTP + backup codes, revokes
    other sessions and downgrades the current one to enroll scope, so the
    SPA immediately walks through fresh QR enrollment.
  - `GET /api/account/sessions` / `POST /api/account/sessions/revoke` —
    list live sessions (public id = first 16 hex of the token hash; the
    token itself is never exposed) and revoke one by id or all others.
- WireGuard peer onboarding helper (VPN page) — generates text only,
  **never touches live VPN state** (Ansible/`group_vars` remain the source
  of truth for peers):
  - `GET /api/wireguard/onboarding-info` — server public key
    (`sudo wg show wg0 pubkey`, exact-argv sudoers rule), listen port,
    current WAN endpoint hint (`ip -j` on `wan_interface`, unprivileged),
    and a suggested free peer IP (first host in `wireguard_network` not
    taken by the server address or an existing peer's `allowed_ips`).
  - `POST /api/wireguard/generate-peer` — X25519 keypair via
    `cryptography` (OpenSSL clamps the scalar, so it is byte-for-byte
    `wg genkey`-compatible), name/allowed_ips validated + canonicalized;
    returns the private key (shown once, never stored or logged), a
    ready-to-import client config, and a `group_vars` snippet to paste +
    `ansible-playbook --tags wireguard`. Audit records name + pubkey
    prefix only.
- DHCP lease-history chart (DHCP page):
  - Persisted sampler thread counts active leases every
    `dashboard_lease_sample_minutes` (default 5) into SQLite
    `lease_history`, pruned to `dashboard_lease_history_days` (default 7);
    degrades silently when the dhcp_dns tooling is absent.
  - `GET /api/dhcp/history` → ascending `{ts, count}` points +
    interval/retention metadata; rendered as a `@mantine/charts`
    LineChart.
- Passkeys (WebAuthn) as an ADDITIONAL second factor:
  - `py-webauthn` 2.x ceremonies: registration
    (`POST /api/account/webauthn/register/options` → browser
    `navigator.credentials.create` → `POST .../register/verify`), login
    MFA (`login` returns `webauthn_options` when the account has
    passkeys; `POST /api/auth/mfa-webauthn` verifies the assertion),
    management (`GET/POST /api/account/webauthn/credentials[/delete]`).
  - TOTP stays mandatory: passkeys can never lock an account out, and a
    failed passkey attempt leaves the TOTP challenge for the same login
    usable (separate single-use challenges per factor).
  - `rp_id` = `dashboard_hostname`, `origin` = the exact HTTPS URL — so
    passkeys work via the DNS name only (not the raw IP). Configured via
    `ROUTERDASH_RP_ID` / `ROUTERDASH_ORIGIN` in the env template; the
    feature reports itself disabled when unset.
  - Sign counters are tracked (clone detection), credentials are UNIQUE
    per authenticator, everything is audited. Headless-tested with a
    synthetic ES256 authenticator in `tests/test_routerdash.py`
    (registration, login, replay, tampered signature, imposter
    credential, deletion, TOTP fallback).
- Housekeeping (runs on the lease-sampler tick): purges expired sessions,
  unconsumed MFA/registration challenges and stale login-failure rows;
  prunes `lease_history` past retention and the audit log past
  `dashboard_audit_retention_days` (default 365; 0 keeps forever). Live
  sessions are never touched.

Next increments (ideas):

1. Per-host traffic accounting, DNS record editing via `nsupdate`
   (conflicts with Ansible-managed static zones — would need a design
   decision first).
2. Dashboard-driven `ansible-playbook` runs (needs a job-runner design).
