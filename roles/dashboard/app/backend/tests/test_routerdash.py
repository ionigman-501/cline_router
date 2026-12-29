"""Self-contained tests for the routerdash backend (no pytest needed).

Run from roles/dashboard/app/backend with dependencies installed (plus
httpx, which FastAPI's TestClient needs):

    pip install -r requirements.txt httpx
    python3 tests/test_routerdash.py

What it covers:
  * output parsers (dhcp-leases tables, firewall state files, wg dump);
  * the full auth flow (login -> forced TOTP enrollment -> confirm ->
    full session -> MFA login -> backup codes -> logout);
  * every mutating endpoint: exact sudo-wrapped argv, input validation
    (422), tool rejections (409), kill-switch step-up re-auth (401 paths)
    and the audit log.

The router tools don't exist on a dev machine, so fake scripts are
created in a temp dir and routerdash.tools' path constants are patched.
A recorder wraps subprocess.run: it asserts/records the sudo prefix,
then executes the fake script directly (simulating passwordless sudo).
"""

import os
import pathlib
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile

BACKEND_DIR = pathlib.Path(__file__).resolve().parent.parent
TEST_ROOT = pathlib.Path(tempfile.mkdtemp(prefix="routerdash-test-"))

os.environ["ROUTERDASH_DB"] = str(TEST_ROOT / "routerdash.db")
os.environ["ROUTERDASH_SECRET_KEY_FILE"] = str(TEST_ROOT / "secret_key")
os.environ["ROUTERDASH_WWW"] = str(TEST_ROOT / "www")
os.environ["ROUTERDASH_ISSUER"] = "router.bigblack.lan"
os.environ["ROUTERDASH_DNS_DOMAIN"] = "bigblack.lan"
os.environ["ROUTERDASH_DNS_FORWARD_ZONE"] = str(TEST_ROOT / "db.bigblack.lan")
os.environ["ROUTERDASH_DNS_REVERSE_ZONE"] = str(TEST_ROOT / "db.1.168.192")
os.environ["ROUTERDASH_SERVICES"] = "svc-a.service,bad;rm -rf,x"
os.environ["ROUTERDASH_RP_ID"] = "testserver"
os.environ["ROUTERDASH_ORIGIN"] = "https://testserver"
os.environ["ROUTERDASH_AUDIT_RETENTION_DAYS"] = "30"
os.environ["ROUTERDASH_REBOOT_DELAY"] = "0"
# the suite deliberately fails logins/step-ups many times; keep the lockout
# threshold out of the way (production default is 5)
os.environ["ROUTERDASH_LOGIN_MAX_FAILURES"] = "50"
(TEST_ROOT / "www").mkdir()

# Zone fixtures in the exact shape the dhcp_dns role templates render
# (parenthesized multi-line SOA, comments, $TTL).
(TEST_ROOT / "db.bigblack.lan").write_text(
    """; Managed by Ansible — do not edit by hand
; Forward zone for bigblack.lan
$TTL 3600
@   IN  SOA ns.bigblack.lan. admin.bigblack.lan. (
        12345678   ; serial (hash of the records below — changes only when they do)
        3600                            ; refresh
        900                             ; retry
        604800                          ; expire
        300 )                           ; negative cache TTL

@       IN  NS      ns.bigblack.lan.
ns      IN  A       192.168.1.1
router  IN  A       192.168.1.1
printer IN  A       192.168.1.50
"""
)
(TEST_ROOT / "db.1.168.192").write_text(
    """; Managed by Ansible — do not edit by hand
; Reverse zone for 192.168.1.0/24
$TTL 3600
@   IN  SOA ns.bigblack.lan. admin.bigblack.lan. (
        87654321   ; serial
        3600                            ; refresh
        900                             ; retry
        604800                          ; expire
        300 )                           ; negative cache TTL

@       IN  NS      ns.bigblack.lan.
1       IN  PTR     router.bigblack.lan.
50      IN  PTR     printer.bigblack.lan.
"""
)

sys.path.insert(0, str(BACKEND_DIR))

from cryptography.fernet import Fernet  # noqa: E402

(TEST_ROOT / "secret_key").write_text(Fernet.generate_key().decode())

import routerdash.tools as t  # noqa: E402

FAKE = TEST_ROOT / "fake"
FAKE.mkdir()


def _script(name: str, body: str) -> str:
    path = FAKE / name
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


_script(
    "protective_shell",
    """echo "CALL: $*" >> {log}
if [ "$1" = "status" ]; then
  echo "protective_shell: INACTIVE (normal firewall rules in effect)"
else
  echo "protective_shell $1: done"
fi""".format(log=FAKE / "calls.log"),
)
_script(
    "wan_block",
    """echo "CALL: $*" >> {log}
if [ "$2" = "198.51.100.99" ]; then
  echo "error: 198.51.100.99 is already in the blocklist" >&2
  exit 1
fi
echo "wan_block $1: ok"
""".format(log=FAKE / "calls.log"),
)
_script(
    "port_forward",
    """echo "CALL: $*" >> {log}
if [ "$1" = "add" ] && [ "$2" = "22" ]; then
  echo "error: refusing to forward privileged port 22" >&2
  exit 1
fi
echo "port_forward $1: ok"
""".format(log=FAKE / "calls.log"),
)
_script(
    "dhcp-leases",
    """echo "CALL: $*" >> {log}
case "$1" in
  --list)
    echo "IP ADDRESS     MAC ADDRESS        HOSTNAME  STARTS               ENDS                 LEFT   STATE"
    echo "--------------------------------------------------------------------------------------------------"
    echo "192.168.1.100  aa:bb:cc:dd:ee:01  laptop    2026-12-29 10:00:00  2026-12-29 22:00:00  5h23m  active"
    ;;
  --show-reservations)
    echo "reservation file: /etc/kea/kea-reservations.json"
    echo "NAME                     MAC               IP              SOURCE"
    echo "printer                  aa:bb:cc:dd:ee:ff 192.168.1.50    runtime"
    ;;
  *)
    echo "dhcp-leases $*: Done."
    ;;
esac
""".format(log=FAKE / "calls.log"),
)
_script(
    "wg",
    """echo "CALL: $*" >> {log}
if [ "$3" = "pubkey" ]; then
  echo "SERVERPUBKEYFAKE123="
elif [ "$3" = "dump" ]; then
  printf 'PRIVKEYSECRET\\tSERVERPUBKEYFAKE123=\\t51820\\t00000000\\n'
  printf 'peerpub1\\t(none)\\t1.2.3.4:5678\\t10.44.0.2/32\\t1767040000\\t12345\\t67890\\t25\\n'
  printf 'peerpub2\\t(none)\\t(none)\\t10.44.0.5/32\\t0\\t0\\t0\\toff\\n'
fi
""".format(log=FAKE / "calls.log"),
)
_script(
    "systemctl",
    """echo "CALL: systemctl $*" >> {log}
echo "fake systemctl $*: ok"
""".format(log=FAKE / "calls.log"),
)

(FAKE / "wan_blocklist.conf").write_text(
    "# comment\n203.0.113.66  # scanners\n198.51.100.0/24\n"
)
(FAKE / "port_forward.conf").write_text(
    "# comment\n80 192.168.1.66 8080  # web\n443 192.168.1.10 443\n"
)

t.TOOL_PROTECTIVE_SHELL = str(FAKE / "protective_shell")
t.TOOL_WAN_BLOCK = str(FAKE / "wan_block")
t.TOOL_PORT_FORWARD = str(FAKE / "port_forward")
t.TOOL_DHCP_LEASES = str(FAKE / "dhcp-leases")
t.WAN_BLOCKLIST_FILE = FAKE / "wan_blocklist.conf"
t.PORT_FORWARD_FILE = FAKE / "port_forward.conf"

recorded: list[tuple] = []
_orig_run = subprocess.run


def _recording_run(argv, **kw):
    a = list(argv)
    sudo_user = None
    if a[0] == "sudo":
        a = a[1:]
        assert a[0] == "-n", a
        a = a[1:]
        if a[0] == "-u":
            sudo_user, a = a[1], a[2:]
        else:
            sudo_user = "root"
    recorded.append((sudo_user, a))
    return _orig_run(a, **kw)


subprocess.run = _recording_run

PASS = 0


def check(label, cond, extra=""):
    global PASS
    assert cond, f"FAIL: {label} {extra}"
    PASS += 1
    print(f"ok: {label}")


def _b64url_decode(s: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeAuthenticator:
    """Minimal WebAuthn authenticator for headless tests: ES256 (P-256),
    'none' attestation format, incrementing signature counter. Produces the
    exact JSON shape browsers send (base64url fields)."""

    def __init__(self, rp_id: str, origin: str):
        from cryptography.hazmat.primitives.asymmetric import ec

        self._key = ec.generate_private_key(ec.SECP256R1())
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = os.urandom(32)
        self.sign_count = 0

    @staticmethod
    def _b64url(data: bytes) -> str:
        import base64

        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    def _cose_public_key(self) -> bytes:
        import cbor2

        nums = self._key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,  # kty: EC2
                3: -7,  # alg: ES256
                -1: 1,  # crv: P-256
                -2: nums.x.to_bytes(32, "big"),
                -3: nums.y.to_bytes(32, "big"),
            }
        )

    def _client_data(self, typ: str, challenge: bytes) -> bytes:
        import json as _json

        return _json.dumps(
            {
                "type": typ,
                "challenge": self._b64url(challenge),
                "origin": self.origin,
                "crossOrigin": False,
            }
        ).encode()

    def _rp_id_hash(self) -> bytes:
        import hashlib

        return hashlib.sha256(self.rp_id.encode()).digest()

    def register(self, challenge: bytes) -> dict:
        import cbor2

        client_data = self._client_data("webauthn.create", challenge)
        attested = (
            b"\x00" * 16  # AAGUID
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_public_key()
        )
        # flags: UP (0x01) | UV (0x04) | AT (0x40)
        auth_data = self._rp_id_hash() + bytes([0x45]) + (0).to_bytes(4, "big") + attested
        attestation_object = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        cred = self._b64url(self.credential_id)
        return {
            "id": cred,
            "rawId": cred,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": self._b64url(client_data),
                "attestationObject": self._b64url(attestation_object),
            },
        }

    def authenticate(self, challenge: bytes, tamper: bool = False) -> dict:
        import hashlib
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        self.sign_count += 1
        client_data = self._client_data("webauthn.get", challenge)
        # flags: UP | UV
        auth_data = self._rp_id_hash() + bytes([0x05]) + self.sign_count.to_bytes(4, "big")
        client_hash = hashlib.sha256(client_data).digest()
        signature = self._key.sign(auth_data + client_hash, ec.ECDSA(hashes.SHA256()))
        if tamper:
            signature = bytes([signature[0] ^ 0xFF]) + signature[1:]  # breaks DER tag
        cred = self._b64url(self.credential_id)
        return {
            "id": cred,
            "rawId": cred,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": {
                "clientDataJSON": self._b64url(client_data),
                "authenticatorData": self._b64url(auth_data),
                "signature": self._b64url(signature),
                "userHandle": None,
            },
        }


# ---------------------------------------------------------------- parsers

def test_parsers():
    from routerdash.tools import (
        LEASE_HEADERS,
        RESERVATION_HEADERS,
        parse_port_forwards,
        parse_table_by_headers,
        parse_wan_blocklist,
    )

    lease_out = (
        "IP ADDRESS     MAC ADDRESS        HOSTNAME  STARTS               ENDS                 LEFT   STATE\n"
        "--------------------------------------------------------------------------------------------------\n"
        "192.168.1.100  aa:bb:cc:dd:ee:01  laptop    2026-12-29 10:00:00  2026-12-29 22:00:00  5h23m  active\n"
        "192.168.1.102  -                  -         -                    2026-12-30 01:00:00  1d02h  active\n"
    )
    rows = parse_table_by_headers(lease_out, LEASE_HEADERS)
    check("lease table rows", len(rows) == 2, str(rows))
    check(
        "lease row fields",
        rows[0] == {
            "ip_address": "192.168.1.100",
            "mac_address": "aa:bb:cc:dd:ee:01",
            "hostname": "laptop",
            "starts": "2026-12-29 10:00:00",
            "ends": "2026-12-29 22:00:00",
            "left": "5h23m",
            "state": "active",
        },
        str(rows[0]),
    )
    check("empty lease table", parse_table_by_headers(
        "IP ADDRESS  MAC ADDRESS  HOSTNAME  STARTS  ENDS  LEFT  STATE\n"
        "------------------------------------------------------------\n(no leases)\n",
        LEASE_HEADERS,
    ) == [])

    res_out = (
        "reservation file: /etc/kea/kea-reservations.json\n"
        "NAME                     MAC               IP              SOURCE\n"
        "printer                  aa:bb:cc:dd:ee:ff 192.168.1.50    runtime\n"
    )
    rows = parse_table_by_headers(res_out, RESERVATION_HEADERS)
    check("reservation row", rows == [{
        "name": "printer", "mac": "aa:bb:cc:dd:ee:ff",
        "ip": "192.168.1.50", "source": "runtime"}], str(rows))

    check("blocklist parse", parse_wan_blocklist(
        "# c\n203.0.113.66  # scanners\n198.51.100.0/24\n"
    ) == [
        {"target": "203.0.113.66", "note": "scanners"},
        {"target": "198.51.100.0/24", "note": ""},
    ])
    check("forward parse", parse_port_forwards(
        "# c\n80 192.168.1.66 8080  # web\n"
    ) == [{"forward_port": 80, "target_ip": "192.168.1.66",
           "target_port": 8080, "note": "web"}])

    # wg dump: tab-separated; first line holds the server private key.
    wg_out = (
        "PRIV\tPUB\t51820\t00000000\n"
        "peerpub1\t(none)\t1.2.3.4:5678\t10.44.0.2/32\t1767040000\t12345\t67890\t25\n"
        "peerpub2\t(none)\t(none)\t10.44.0.3/32,192.168.1.0/24\t0\t0\t0\toff\n"
    )
    lines = [ln for ln in wg_out.splitlines() if ln.strip()]
    peers = []
    for line in lines[1:]:
        f = line.split("\t")
        peers.append({
            "public_key": f[0],
            "endpoint": None if f[2] == "(none)" else f[2],
            "allowed_ips": [] if f[3] == "(none)" else f[3].split(","),
            "latest_handshake": int(f[4]) if f[4].isdigit() else None,
        })
    check("wg peers parsed, private key line skipped",
          peers[0]["endpoint"] == "1.2.3.4:5678"
          and peers[1]["allowed_ips"] == ["10.44.0.3/32", "192.168.1.0/24"]
          and all("PRIV" != p["public_key"] for p in peers), str(peers))


# ------------------------------------------------------------ app / auth

def test_zone_parser():
    """parse_zone against the exact fixture the dhcp_dns role templates."""
    from routerdash.tools import parse_zone

    fwd = parse_zone((TEST_ROOT / "db.bigblack.lan").read_text(), "bigblack.lan")
    check("zone: forward serial", fwd["serial"] == 12345678, str(fwd["serial"]))
    names = {(r["name"], r["type"]): r["rdata"] for r in fwd["records"]}
    check("zone: @ NS -> origin", ("bigblack.lan", "NS") in names, str(names))
    check("zone: A records FQDN'd", names.get(("printer.bigblack.lan", "A")) == "192.168.1.50", str(names))
    check("zone: $TTL applied", all(r["ttl"] == 3600 for r in fwd["records"]), str(fwd["records"]))
    check("zone: SOA excluded from records", all(r["type"] != "SOA" for r in fwd["records"]))

    rev = parse_zone((TEST_ROOT / "db.1.168.192").read_text(), "1.168.192.in-addr.arpa")
    check("zone: reverse serial", rev["serial"] == 87654321, str(rev["serial"]))
    ptrs = {r["name"]: r["rdata"] for r in rev["records"] if r["type"] == "PTR"}
    check("zone: PTR normalized", ptrs.get("1.1.168.192.in-addr.arpa") == "router.bigblack.lan.", str(ptrs))
    check("zone: PTR host", ptrs.get("50.1.168.192.in-addr.arpa") == "printer.bigblack.lan.", str(ptrs))

    # comments with parens/semicolons must not break depth tracking
    tricky = parse_zone(
        '$TTL 60\n@ IN SOA ns.x. admin.x. ( 1 ; c (mment\n 60 60 60 60 )\na IN A 1.2.3.4 ; note "with ; quote\n',
        "x",
    )
    check("zone: tricky comments", tricky["serial"] == 1 and len(tricky["records"]) == 1, str(tricky))


def test_metrics():
    """Sampler math against a fake /proc/net/dev (runs before the app's
    background sampler thread exists)."""
    import time

    import routerdash.metrics as m

    fake_proc = TEST_ROOT / "net_dev"
    header = (
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
    )
    fake_proc.write_text(header + "  fake0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n")
    orig = t.PROC_NET_DEV
    t.PROC_NET_DEV = fake_proc
    try:
        m.clear_samples()
        m.sample_once()
        time.sleep(0.05)
        fake_proc.write_text(header + "  fake0: 6000 15 0 0 0 0 0 0 12000 25 0 0 0 0 0 0\n")
        m.sample_once()
        r = m.rates()
        check("metrics: series present", "fake0" in r["series"], str(r))
        pt = r["series"]["fake0"][-1]
        # 5000 rx / 10000 tx bytes over >=0.05 s
        check("metrics: rx rate", 1000 <= pt["rx"] <= 100000, str(pt))
        check("metrics: tx rate", 2000 <= pt["tx"] <= 200000, str(pt))

        # counter reset (negative delta) must be skipped, not rendered huge
        fake_proc.write_text(header + "  fake0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
        m.sample_once()
        pts = m.rates()["series"]["fake0"]
        check("metrics: counter reset skipped", all(p["rx"] >= 0 and p["tx"] >= 0 for p in pts), str(pts))
    finally:
        t.PROC_NET_DEV = orig
        m.clear_samples()


def test_app():
    import pyotp
    from fastapi.testclient import TestClient

    import routerdash.metrics as metrics
    from routerdash.db import init_db
    from routerdash.main import app
    from routerdash.security import create_user

    # keep the lifespan sampler thread out of the way during the test
    metrics.SAMPLE_INTERVAL_SECONDS = 3600

    init_db()
    create_user("admin", "correct-horse-battery")

    # NOTE: base_url must be https — the session cookie is Secure, and
    # httpx will not send Secure cookies over http.
    with TestClient(app, base_url="https://testserver") as c:
        r = c.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        check("bad password 401", r.status_code == 401, r.text)

        r = c.post("/api/auth/login", json={"username": "nosuchuser", "password": "whatever"})
        check("unknown user 401 (timing-equalized path)", r.status_code == 401, r.text)
        check("unknown user detail identical", r.json()["detail"] == "Invalid username or password", r.text)

        r = c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
        check("login forces enrollment", r.json()["status"] == "enrollment_required", r.text)

        r = c.get("/api/system")
        check("enroll scope cannot read system", r.status_code == 403, r.text)

        setup = c.get("/api/auth/totp/setup").json()
        secret = setup["secret"]
        check("setup payload", len(secret) >= 16 and setup["qr_svg"].lstrip().startswith("<svg")
              and len(setup["backup_codes"]) == 8, str(setup.keys()))
        backup = setup["backup_codes"][0]

        r = c.post("/api/auth/totp/confirm", json={"code": "000000"})
        check("confirm wrong code 401", r.status_code == 401, r.text)
        r = c.post("/api/auth/totp/confirm", json={"code": pyotp.TOTP(secret).now()})
        check("confirm ok", r.json()["status"] == "ok", r.text)
        me = c.get("/api/auth/me").json()
        check("full scope after enrollment", me["scope"] == "full" and me["totp_enabled"], str(me))

        r = c.post("/api/auth/logout")
        check("logout ok", r.json()["status"] == "ok", r.text)
        check("session dead after logout", c.get("/api/auth/me").status_code == 401)

        login = c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
        check("re-login requires mfa", login["status"] == "mfa_required", str(login))
        ch = login["challenge_token"]
        r = c.post("/api/auth/mfa", json={"challenge_token": ch, "code": pyotp.TOTP(secret).now()})
        check("mfa ok", r.json()["status"] == "ok", r.text)
        r = c.post("/api/auth/mfa", json={"challenge_token": ch, "code": pyotp.TOTP(secret).now()})
        check("challenge single use", r.status_code == 401, r.text)

        login = c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
        r = c.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": backup})
        check("backup code accepted", r.json()["status"] == "ok", r.text)
        login = c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
        r = c.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": backup})
        check("backup code single use", r.status_code == 401, r.text)

        # fresh full session for the mutation tests
        login = c.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
        c.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"],
                                      "code": pyotp.TOTP(secret).now()})

        _test_reads(c)
        _test_mutations(c, secret)
        _test_observability(c)
        _test_dns(c)
        new_secret, new_pw = _test_account(c, secret)
        _test_wg_onboarding(c)
        _test_lease_history(c)
        _test_passkeys(c, new_secret, new_pw)
        _test_reboot(c, new_secret, new_pw)
        _test_housekeeping(c)
        _test_cli(c)
        _test_session_expiry()

    # unauthenticated mutations
    anon = TestClient(app, base_url="https://testserver")
    r = anon.post("/api/firewall/blocklist", json={"action": "add", "target": "1.2.3.4"})
    check("mutation unauthenticated 401", r.status_code == 401, r.text)

    _test_audit()


def _test_reads(c):
    fw = c.get("/api/firewall").json()
    check("blocklist read", [e["target"] for e in fw["blocklist"]] == ["203.0.113.66", "198.51.100.0/24"], str(fw))
    check("forwards read", fw["port_forwards"][0] == {
        "forward_port": 80, "target_ip": "192.168.1.66",
        "target_port": 8080, "note": "web"}, str(fw))
    check("kill switch inactive", fw["protective_shell_active"] is False, str(fw))
    check("leases read", c.get("/api/dhcp/leases").json()["leases"][0]["ip_address"] == "192.168.1.100")
    check("reservations read", c.get("/api/dhcp/reservations").json()["reservations"][0]["name"] == "printer")
    sysinfo = c.get("/api/system").json()
    check("system read", "hostname" in sysinfo and isinstance(sysinfo["interfaces"], list))


def _test_mutations(c, secret):
    import pyotp

    def last():
        return recorded[-1]

    r = c.post("/api/firewall/blocklist", json={"action": "add", "target": "203.0.113.77", "note": "test note"})
    check("block add 200", r.status_code == 200, r.text)
    check("block add argv", last() == ("root", [t.TOOL_WAN_BLOCK, "add", "203.0.113.77", "--note", "test note"]), str(last()))

    c.post("/api/firewall/blocklist", json={"action": "add", "target": "203.0.113.78"})
    check("block add without note argv", last() == ("root", [t.TOOL_WAN_BLOCK, "add", "203.0.113.78"]), str(last()))

    check("block bad target 422", c.post("/api/firewall/blocklist",
          json={"action": "add", "target": "999.1.1.1"}).status_code == 422)

    r = c.post("/api/firewall/blocklist", json={"action": "add", "target": "198.51.100.99"})
    check("tool rejection 409", r.status_code == 409 and "already" in r.json()["detail"], r.text)

    c.post("/api/firewall/blocklist", json={"action": "remove", "target": "203.0.113.66"})
    check("block remove argv", last() == ("root", [t.TOOL_WAN_BLOCK, "remove", "203.0.113.66"]), str(last()))

    c.post("/api/firewall/blocklist", json={"action": "add", "target": "10.0.0.5/24"})
    check("CIDR canonicalized", last()[1][2] == "10.0.0.0/24", str(last()))

    c.post("/api/firewall/port-forwards", json={"action": "add", "forward_port": 8080,
                                                "target_ip": "192.168.1.20", "target_port": 80, "note": "web2"})
    check("forward add argv", last() == ("root", [t.TOOL_PORT_FORWARD, "add", "8080", "192.168.1.20", "80", "--note", "web2"]), str(last()))

    c.post("/api/firewall/port-forwards", json={"action": "add", "forward_port": 9000,
                                                "target_ip": "192.168.1.21", "target_port": 0})
    check("forward default target port", last() == ("root", [t.TOOL_PORT_FORWARD, "add", "9000", "192.168.1.21", "9000"]), str(last()))

    r = c.post("/api/firewall/port-forwards", json={"action": "add", "forward_port": 22,
                                                    "target_ip": "192.168.1.22", "target_port": 22})
    check("forward tool rejection 409", r.status_code == 409, r.text)
    check("forward bad ip 422", c.post("/api/firewall/port-forwards", json={
          "action": "add", "forward_port": 80, "target_ip": "not-an-ip"}).status_code == 422)
    check("forward bad port 422", c.post("/api/firewall/port-forwards", json={
          "action": "add", "forward_port": 70000, "target_ip": "192.168.1.20"}).status_code == 422)

    c.post("/api/firewall/port-forwards", json={"action": "delete", "forward_port": 80})
    check("forward delete argv", last() == ("root", [t.TOOL_PORT_FORWARD, "delete", "80"]), str(last()))

    c.post("/api/dhcp/leases/expire", json={"target": "192.168.1.105"})
    check("expire argv (as _kea)", last() == ("_kea", [t.TOOL_DHCP_LEASES, "--expire", "192.168.1.105"]), str(last()))
    c.post("/api/dhcp/leases/expire", json={"target": "AA:BB:CC:DD:EE:FF"})
    check("expire MAC lowercased", last() == ("_kea", [t.TOOL_DHCP_LEASES, "--expire", "aa:bb:cc:dd:ee:ff"]), str(last()))
    check("expire bad target 422", c.post("/api/dhcp/leases/expire",
          json={"target": "banana!"}).status_code == 422)

    c.post("/api/dhcp/reservations", json={"action": "reserve", "ip": "192.168.1.60",
                                           "mac": "AA:BB:CC:11:22:33", "name": "nas"})
    check("reserve argv", last() == ("_kea", [t.TOOL_DHCP_LEASES, "--reserve", "192.168.1.60", "aa:bb:cc:11:22:33", "nas"]), str(last()))
    check("reserve bad mac 422", c.post("/api/dhcp/reservations", json={
          "action": "reserve", "ip": "192.168.1.61", "mac": "xyz", "name": "bad"}).status_code == 422)
    check("reserve bad name 422", c.post("/api/dhcp/reservations", json={
          "action": "reserve", "ip": "192.168.1.61", "mac": "aa:bb:cc:11:22:33", "name": "bad name!"}).status_code == 422)
    check("reserve missing fields 422", c.post("/api/dhcp/reservations", json={
          "action": "reserve", "ip": "", "mac": "", "name": ""}).status_code == 422)

    c.post("/api/dhcp/reservations", json={"action": "unreserve", "name": "printer"})
    check("unreserve argv", last() == ("_kea", [t.TOOL_DHCP_LEASES, "--unreserve", "printer"]), str(last()))

    # kill switch: step-up re-auth required
    r = c.post("/api/firewall/kill-switch", json={"enabled": True, "password": "wrong",
                                                  "code": pyotp.TOTP(secret).now()})
    check("kill switch wrong password 401", r.status_code == 401, r.text)
    r = c.post("/api/firewall/kill-switch", json={"enabled": True, "password": "correct-horse-battery",
                                                  "code": "000000"})
    check("kill switch wrong code 401", r.status_code == 401, r.text)
    r = c.post("/api/firewall/kill-switch", json={"enabled": True, "password": "correct-horse-battery",
                                                  "code": pyotp.TOTP(secret).now()})
    check("kill switch on argv", r.status_code == 200 and last() == ("root", [t.TOOL_PROTECTIVE_SHELL, "on"]), str(last()))
    r = c.post("/api/firewall/kill-switch", json={"enabled": False, "password": "correct-horse-battery",
                                                  "code": pyotp.TOTP(secret).now()})
    check("kill switch off argv", r.status_code == 200 and last() == ("root", [t.TOOL_PROTECTIVE_SHELL, "off"]), str(last()))


def _test_observability(c):
    r = c.get("/api/system/throughput")
    j = r.json()
    check("throughput shape", r.status_code == 200 and "interval" in j and isinstance(j["series"], dict), r.text)

    r = c.get("/api/audit?limit=5")
    j = r.json()
    check("audit limit honored", r.status_code == 200 and 0 < len(j["entries"]) <= 5, r.text)
    check("audit fields", {"ts", "username", "action", "detail", "src_ip"} <= set(j["entries"][0]), str(j["entries"][0]))
    ts = [e["ts"] for e in j["entries"]]
    check("audit newest first", ts == sorted(ts, reverse=True), str(ts))
    check("audit bad limit 422", c.get("/api/audit?limit=0").status_code == 422)

    r = c.get("/api/audit.csv")
    check("audit csv 200", r.status_code == 200 and r.headers["content-type"].startswith("text/csv"), r.text[:80])
    lines = r.text.strip().splitlines()
    check("audit csv header", lines[0] == "time_utc,unix_ts,username,action,detail,src_ip", lines[0])
    check("audit csv rows", len(lines) > 5, str(len(lines)))
    check("audit csv disposition", "attachment" in r.headers.get("content-disposition", ""))


def _test_account(c, secret):
    import pyotp
    from fastapi.testclient import TestClient

    from routerdash.main import app

    # --- services health endpoint ---
    r = c.get("/api/services")
    j = r.json()
    check("services 200", r.status_code == 200, r.text)
    units = [s["unit"] for s in j["services"]]
    check("services filter drops shell-metachar units", units == ["svc-a.service", "x"], str(units))
    check("services have states", all(isinstance(s["state"], str) and s["state"] for s in j["services"]), str(j))

    # --- sessions ---
    sess = c.get("/api/account/sessions").json()["sessions"]
    check("sessions listed", len(sess) >= 1, str(sess))
    check("sessions current flag", any(s["current"] for s in sess), str(sess))
    check("sessions leak no token material", all(len(s["id"]) == 16 for s in sess), str(sess))
    current_id = next(s["id"] for s in sess if s["current"])

    # earlier auth flows (mfa login, backup-code login) left live sessions
    # behind, so identify c2's session by diffing IDs, not by absolute count
    before_ids = {s["id"] for s in c.get("/api/account/sessions").json()["sessions"]}
    c2 = TestClient(app, base_url="https://testserver")
    login = c2.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
    r = c2.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": pyotp.TOTP(secret).now()})
    check("second session established", r.json()["status"] == "ok" and c2.get("/api/auth/me").status_code == 200, r.text)
    sess = c.get("/api/account/sessions").json()["sessions"]
    new_ids = [s["id"] for s in sess if s["id"] not in before_ids]
    check("second session listed", len(new_ids) == 1, str(sess))

    other_id = new_ids[0]
    r = c.post("/api/account/sessions/revoke", json={"id": other_id, "others": False})
    check("revoke by id", r.status_code == 200 and r.json()["revoked"] == 1, r.text)
    check("revoked session dead", c2.get("/api/auth/me").status_code == 401)

    check("revoke id+others 422", c.post("/api/account/sessions/revoke", json={"id": other_id, "others": True}).status_code == 422)
    check("revoke neither 422", c.post("/api/account/sessions/revoke", json={"others": False}).status_code == 422)
    check("revoke malformed id 422", c.post("/api/account/sessions/revoke", json={"id": "XYZ", "others": False}).status_code == 422)
    check("revoke unknown id 404", c.post("/api/account/sessions/revoke", json={"id": "0" * 16, "others": False}).status_code == 404)
    check("revoke current session 400", c.post("/api/account/sessions/revoke", json={"id": current_id, "others": False}).status_code == 400)

    login = c2.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"}).json()
    c2.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": pyotp.TOTP(secret).now()})
    r = c.post("/api/account/sessions/revoke", json={"others": True})
    check("revoke others", r.status_code == 200 and r.json()["revoked"] >= 1, r.text)
    check("others dead after revoke-others", c2.get("/api/auth/me").status_code == 401)
    check("current survives revoke-others", c.get("/api/auth/me").status_code == 200)

    # --- password change ---
    r = c.post("/api/account/password", json={"current_password": "wrong", "new_password": "new-secret-pass-1"})
    check("password wrong current 401", r.status_code == 401, r.text)
    check("password too short 422", c.post("/api/account/password", json={
        "current_password": "correct-horse-battery", "new_password": "short"}).status_code == 422)
    check("password unchanged 422", c.post("/api/account/password", json={
        "current_password": "correct-horse-battery", "new_password": "correct-horse-battery"}).status_code == 422)
    r = c.post("/api/account/password", json={"current_password": "correct-horse-battery", "new_password": "new-secret-pass-1"})
    check("password changed", r.status_code == 200 and r.json()["status"] == "ok", r.text)
    check("old password rejected", c.post("/api/auth/login", json={
        "username": "admin", "password": "correct-horse-battery"}).status_code == 401)
    r = c.post("/api/auth/login", json={"username": "admin", "password": "new-secret-pass-1"})
    check("new password accepted", r.json()["status"] == "mfa_required", r.text)
    check("current session survives password change", c.get("/api/auth/me").json()["scope"] == "full")

    # --- 2FA reset + forced re-enrollment ---
    r = c.post("/api/account/2fa/reset")
    check("2fa reset ok", r.status_code == 200, r.text)
    check("session downgraded to enroll", c.get("/api/auth/me").json()["scope"] == "enroll")
    check("enroll scope blocks reads", c.get("/api/system").status_code == 403)
    setup = c.get("/api/auth/totp/setup").json()
    new_secret = setup["secret"]
    check("re-enroll issues new secret", new_secret != secret)
    r = c.post("/api/auth/totp/confirm", json={"code": pyotp.TOTP(new_secret).now()})
    check("re-enroll confirmed", r.json()["status"] == "ok", r.text)
    check("back to full scope", c.get("/api/auth/me").json()["scope"] == "full")

    login = c.post("/api/auth/login", json={"username": "admin", "password": "new-secret-pass-1"}).json()
    r = c.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": pyotp.TOTP(secret).now()})
    check("old TOTP secret rejected after reset", r.status_code == 401, r.text)
    login = c.post("/api/auth/login", json={"username": "admin", "password": "new-secret-pass-1"}).json()
    r = c.post("/api/auth/mfa", json={"challenge_token": login["challenge_token"], "code": pyotp.TOTP(new_secret).now()})
    check("new TOTP secret works", r.json()["status"] == "ok", r.text)

    return new_secret, "new-secret-pass-1"


def _test_session_expiry():
    """Idle + absolute expiry enforcement and last_seen refresh, at the
    function level (backdated rows instead of real-time waiting)."""
    import time

    from routerdash.config import settings as app_settings
    from routerdash.db import db as _db
    from routerdash.security import create_session, get_session, token_hash

    user_id = 1  # admin
    tok = create_session(user_id, "full", "test")
    check("fresh session valid", get_session(tok) is not None)

    with _db() as conn:
        conn.execute(
            "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
            (int(time.time()) - 120, token_hash(tok)),
        )
    check("session valid after 2min idle", get_session(tok) is not None)
    with _db() as conn:
        row = conn.execute(
            "SELECT last_seen FROM sessions WHERE token_hash = ?", (token_hash(tok),)
        ).fetchone()
    check("last_seen refreshed on read", int(time.time()) - row["last_seen"] <= 2, str(row["last_seen"]))

    with _db() as conn:
        conn.execute(
            "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
            (int(time.time()) - (app_settings.session_idle_minutes * 60 + 60), token_hash(tok)),
        )
    check("idle-expired session rejected", get_session(tok) is None)

    tok2 = create_session(user_id, "full", "test")
    with _db() as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
            (int(time.time()) - 1, token_hash(tok2)),
        )
    check("absolutely-expired session rejected", get_session(tok2) is None)


def _test_cli(c):
    """manage.py CLI behaviors that must match the HTTP endpoints —
    especially: reset-2fa revokes sessions (no full-access-without-2FA
    window). Runs LAST because it kills the live session."""
    import argparse

    from routerdash import manage

    check("cli: live session before reset", c.get("/api/auth/me").status_code == 200)
    manage.cmd_reset_2fa(argparse.Namespace(username="admin"))
    check("cli: reset-2fa revokes sessions", c.get("/api/auth/me").status_code == 401)


def _test_reboot(c, totp_secret, password):
    import time as _time

    import pyotp

    orig = t.TOOL_SYSTEMCTL
    log = FAKE / "calls.log"
    before = log.read_text() if log.exists() else ""
    t.TOOL_SYSTEMCTL = str(FAKE / "systemctl")
    try:
        r = c.post("/api/system/reboot", json={"password": "wrong", "code": pyotp.TOTP(totp_secret).now()})
        check("reboot wrong password 401", r.status_code == 401, r.text)
        r = c.post("/api/system/reboot", json={"password": password, "code": "000000"})
        check("reboot wrong code 401", r.status_code == 401, r.text)
        after_failures = log.read_text() if log.exists() else ""
        check("no reboot on step-up failure", after_failures == before)

        r = c.post("/api/system/reboot", json={"password": password, "code": pyotp.TOTP(totp_secret).now()})
        check("reboot accepted", r.status_code == 200 and r.json()["status"] == "ok", r.text)
        _time.sleep(0.4)  # let the delayed reboot thread fire
        after = log.read_text() if log.exists() else ""
        check("reboot fired via systemctl", "CALL: systemctl reboot" in after[len(before):], after[len(before):])
        check("reboot argv via sudo", ("root", [str(FAKE / "systemctl"), "reboot"]) in recorded, str(recorded[-3:]))
    finally:
        t.TOOL_SYSTEMCTL = orig


def _test_housekeeping(c):
    import time

    import routerdash.housekeeping as hk
    from routerdash.config import settings as app_settings

    now_ts = int(time.time())
    conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, scope, created_at, expires_at, last_seen, src_ip)"
        " VALUES ('expired-hash', 1, 'full', ?, ?, ?, 'test')",
        (now_ts - 99999, now_ts - 10, now_ts - 99999),
    )
    conn.execute(
        "INSERT INTO challenges (token_hash, user_id, created_at, expires_at, src_ip)"
        " VALUES ('expired-chal', 1, ?, ?, 'test')",
        (now_ts - 9999, now_ts - 10),
    )
    conn.execute(
        "INSERT INTO webauthn_challenges (token_hash, challenge, user_id, purpose, expires_at)"
        " VALUES ('expired-wa', 'x', 1, 'auth', ?)",
        (now_ts - 10,),
    )
    conn.execute(
        "INSERT INTO login_failures (username, src_ip, ts) VALUES ('admin', 'test', ?)",
        (now_ts - 999999,),
    )
    old_audit = now_ts - (app_settings.audit_retention_days * 86400 + 3600)
    conn.execute(
        "INSERT INTO audit_log (ts, username, action, detail, src_ip)"
        " VALUES (?, 'admin', 'old.action', '', 'test')",
        (old_audit,),
    )
    conn.commit()
    conn.close()

    check("pre-housekeeping live session", c.get("/api/auth/me").status_code == 200)

    removed = hk.run_once()
    check(
        "housekeeping removed expired rows",
        removed["sessions"] >= 1 and removed["challenges"] >= 1
        and removed["webauthn_challenges"] >= 1 and removed["login_failures"] >= 1
        and removed["audit_log"] >= 1,
        str(removed),
    )

    conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
    left = (
        conn.execute("SELECT COUNT(*) FROM sessions WHERE token_hash='expired-hash'").fetchone()[0],
        conn.execute("SELECT COUNT(*) FROM challenges WHERE token_hash='expired-chal'").fetchone()[0],
        conn.execute("SELECT COUNT(*) FROM webauthn_challenges WHERE token_hash='expired-wa'").fetchone()[0],
        conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='old.action'").fetchone()[0],
    )
    audit_total = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    conn.close()
    check("expired rows purged", left == (0, 0, 0, 0), str(left))
    check("recent audit kept", audit_total > 10, str(audit_total))
    check("live session survived housekeeping", c.get("/api/auth/me").status_code == 200)


def _test_passkeys(c, totp_secret, password):
    import pyotp

    # --- registration ceremony ---
    r = c.post("/api/account/webauthn/register/options", json={"name": "test key"})
    check("passkey register options", r.status_code == 200, r.text)
    opts = r.json()
    reg_token = opts["registration_token"]
    challenge = _b64url_decode(opts["options"]["challenge"])
    check("passkey options rp", opts["options"]["rp"]["id"] == "testserver", str(opts["options"]["rp"]))
    check("passkey options exclude list", isinstance(opts["options"].get("excludeCredentials"), list))

    auth = FakeAuthenticator("testserver", "https://testserver")
    r = c.post("/api/account/webauthn/register/verify", json={
        "registration_token": reg_token, "name": "test key", "response": auth.register(challenge)})
    check("passkey register verify", r.status_code == 200, r.text)

    j = c.get("/api/account/webauthn/credentials").json()
    check("passkey listed", j["enabled"] is True and len(j["passkeys"]) == 1
          and j["passkeys"][0]["name"] == "test key", str(j))

    # same authenticator again -> UNIQUE credential_id -> 409
    opts2 = c.post("/api/account/webauthn/register/options", json={"name": "dupe"}).json()
    r = c.post("/api/account/webauthn/register/verify", json={
        "registration_token": opts2["registration_token"], "name": "dupe",
        "response": auth.register(_b64url_decode(opts2["options"]["challenge"]))})
    check("duplicate passkey 409", r.status_code == 409, r.text)

    r = c.post("/api/account/webauthn/register/verify", json={
        "registration_token": "x" * 32, "name": "n", "response": {}})
    check("bad registration token 401", r.status_code == 401, r.text)

    # junk attestation with a VALID token -> verification failure is audited
    opts3 = c.post("/api/account/webauthn/register/options", json={"name": "junk"}).json()
    r = c.post("/api/account/webauthn/register/verify", json={
        "registration_token": opts3["registration_token"], "name": "junk",
        "response": {"id": "x", "rawId": "x", "type": "public-key", "response": {}}})
    check("junk attestation rejected", r.status_code == 401, r.text)

    # --- login via passkey ---
    c.post("/api/auth/logout")
    login = c.post("/api/auth/login", json={"username": "admin", "password": password}).json()
    check("login offers passkey", login["status"] == "mfa_required" and "webauthn_options" in login,
          str(list(login.keys())))
    wa_challenge = _b64url_decode(login["webauthn_options"]["challenge"])
    check("allowCredentials contains our key",
          any(cr["id"] == FakeAuthenticator._b64url(auth.credential_id)
              for cr in login["webauthn_options"]["allowCredentials"]),
          str(login["webauthn_options"].get("allowCredentials")))
    r = c.post("/api/auth/mfa-webauthn", json={
        "challenge_token": login["challenge_token"], "response": auth.authenticate(wa_challenge)})
    check("passkey login ok", r.status_code == 200 and r.json()["status"] == "ok", r.text)
    check("passkey login full session", c.get("/api/auth/me").json()["scope"] == "full")

    # replaying the consumed challenge fails
    r = c.post("/api/auth/mfa-webauthn", json={
        "challenge_token": login["challenge_token"], "response": auth.authenticate(wa_challenge)})
    check("passkey replay rejected", r.status_code == 401, r.text)

    # tampered signature fails, and the TOTP path for the SAME login survives
    c.post("/api/auth/logout")
    login = c.post("/api/auth/login", json={"username": "admin", "password": password}).json()
    wa_challenge = _b64url_decode(login["webauthn_options"]["challenge"])
    r = c.post("/api/auth/mfa-webauthn", json={
        "challenge_token": login["challenge_token"],
        "response": auth.authenticate(wa_challenge, tamper=True)})
    check("tampered signature rejected", r.status_code == 401, r.text)
    r = c.post("/api/auth/mfa", json={
        "challenge_token": login["challenge_token"], "code": pyotp.TOTP(totp_secret).now()})
    check("TOTP survives failed passkey attempt", r.json()["status"] == "ok", r.text)

    # an unknown credential (imposter authenticator) fails, TOTP still works
    c.post("/api/auth/logout")
    login = c.post("/api/auth/login", json={"username": "admin", "password": password}).json()
    imposter = FakeAuthenticator("testserver", "https://testserver")
    r = c.post("/api/auth/mfa-webauthn", json={
        "challenge_token": login["challenge_token"],
        "response": imposter.authenticate(_b64url_decode(login["webauthn_options"]["challenge"]))})
    check("unknown credential rejected", r.status_code == 401, r.text)
    r = c.post("/api/auth/mfa", json={
        "challenge_token": login["challenge_token"], "code": pyotp.TOTP(totp_secret).now()})
    check("TOTP after imposter attempt", r.json()["status"] == "ok", r.text)

    # sign_count advanced through the successful logins
    creds = c.get("/api/account/webauthn/credentials").json()["passkeys"]
    check("passkey sign_count tracked", creds[0]["sign_count"] >= 1 and creds[0]["last_used"], str(creds[0]))

    # --- deletion: login falls back to TOTP-only ---
    r = c.post("/api/account/webauthn/credentials/delete", json={"id": creds[0]["id"]})
    check("passkey deleted", r.status_code == 200, r.text)
    check("delete unknown 404",
          c.post("/api/account/webauthn/credentials/delete", json={"id": 99999}).status_code == 404)

    c.post("/api/auth/logout")
    login = c.post("/api/auth/login", json={"username": "admin", "password": password}).json()
    check("login without passkey omits webauthn options", "webauthn_options" not in login, str(list(login.keys())))
    r = c.post("/api/auth/mfa", json={
        "challenge_token": login["challenge_token"], "code": pyotp.TOTP(totp_secret).now()})
    check("TOTP login after passkey deletion", r.json()["status"] == "ok", r.text)


def _test_lease_history(c):
    import time

    import routerdash.metrics as m
    from routerdash.config import settings as app_settings

    # the fake dhcp-leases --list fixture returns exactly one active lease
    n = m.sample_leases_once()
    check("lease sample counted", n == 1, str(n))
    check("lease sample repeatable", m.sample_leases_once() == 1)

    # retention: an over-aged row is pruned by the next sample
    conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
    old_ts = int(time.time()) - (app_settings.lease_history_days * 86400 + 600)
    conn.execute("INSERT INTO lease_history (ts, count) VALUES (?, ?)", (old_ts, 99))
    conn.commit()
    conn.close()
    m.sample_leases_once()
    conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
    still = conn.execute("SELECT COUNT(*) FROM lease_history WHERE ts = ?", (old_ts,)).fetchone()[0]
    conn.close()
    check("old history pruned", still == 0, str(still))

    # missing tool degrades to None (no crash, no row)
    orig_tool = t.TOOL_DHCP_LEASES
    t.TOOL_DHCP_LEASES = str(FAKE / "nonexistent-dhcp-leases")
    try:
        check("lease sample tool missing -> None", m.sample_leases_once() is None)
    finally:
        t.TOOL_DHCP_LEASES = orig_tool

    j = c.get("/api/dhcp/history").json()
    check(
        "history endpoint shape",
        "points" in j and "interval_seconds" in j and "retention_days" in j,
        str(j)[:200],
    )
    check("history has points", len(j["points"]) >= 2, str(len(j["points"])))
    ts_list = [p["ts"] for p in j["points"]]
    check("history ascending", ts_list == sorted(ts_list), str(ts_list[:10]))
    check("history counts ints", all(isinstance(p["count"], int) for p in j["points"]))


def _test_wg_onboarding(c):
    import base64 as b64

    from routerdash.config import settings as app_settings

    # disabled path (env default for the suite)
    r = c.get("/api/wireguard/onboarding-info")
    check("wg onboarding disabled", r.status_code == 200 and r.json() == {"enabled": False}, r.text)

    orig = (
        app_settings.wg_enabled, app_settings.wg_interface, app_settings.wg_network,
        app_settings.wg_address, app_settings.wan_iface, t.TOOL_WG,
    )
    try:
        app_settings.wg_enabled = True
        app_settings.wg_interface = "wg0"
        app_settings.wg_network = "10.44.0.0/24"
        app_settings.wg_address = "10.44.0.1/24"
        app_settings.wan_iface = "nope0"  # nonexistent -> graceful endpoint_hint None
        t.TOOL_WG = str(FAKE / "wg")

        j = c.get("/api/wireguard/onboarding-info").json()
        check("wg onboarding info", j["enabled"] is True, str(j))
        check("wg server pubkey via sudo", j["server_public_key"] == "SERVERPUBKEYFAKE123=", str(j))
        # onboarding-info calls pubkey first, then dump (for suggest_ip) —
        # assert the exact sudo-wrapped argv happened, order-independent
        check(
            "wg pubkey argv",
            ("root", [str(FAKE / "wg"), "show", "wg0", "pubkey"]) in recorded,
            str(recorded[-3:]),
        )
        check("wg suggest_ip skips server+used", j["suggest_ip"] == "10.44.0.3/32", str(j["suggest_ip"]))
        check("wg endpoint_hint none for missing iface", j["endpoint_hint"] is None, str(j["endpoint_hint"]))
        check("wg onboarding no errors", j["errors"] == [], str(j["errors"]))

        j = c.get("/api/wireguard").json()
        check("wg peers enabled", j["enabled"] is True and len(j["peers"]) == 2, str(j))
        check("wg peers hide server private key", "PRIVKEYSECRET" not in str(j))

        # generate-peer validation
        check("gen bad name 422", c.post("/api/wireguard/generate-peer", json={
            "name": "bad name!", "allowed_ips": "10.44.0.9/32"}).status_code == 422)
        check("gen bad cidr 422", c.post("/api/wireguard/generate-peer", json={
            "name": "laptop", "allowed_ips": "notacidr"}).status_code == 422)
        check("gen zero cidrs 422", c.post("/api/wireguard/generate-peer", json={
            "name": "laptop", "allowed_ips": ", ,, , ,,"}).status_code == 422)

        r = c.post("/api/wireguard/generate-peer", json={
            "name": "laptop", "allowed_ips": "10.44.0.9/32, 192.168.1.0/24"})
        check("gen peer 200", r.status_code == 200, r.text)
        b = r.json()
        priv_raw = b64.b64decode(b["private_key"])
        pub_raw = b64.b64decode(b["public_key"])
        check("wg keys are 32 raw bytes b64", len(priv_raw) == 32 and len(pub_raw) == 32)
        # wg genkey clamps the scalar: low 3 bits of byte 0 clear, byte 31 top bits 0b01
        check(
            "wg private key clamped (wg-genkey compatible)",
            priv_raw[0] & 0b111 == 0 and priv_raw[31] & 0xC0 == 0x40,
            f"first={priv_raw[0]:#04x} last={priv_raw[31]:#04x}",
        )
        check("gen canonicalizes allowed_ips", b["allowed_ips"] == "10.44.0.9/32, 192.168.1.0/24", b["allowed_ips"])
        check(
            "client config complete",
            all(s in b["client_config"] for s in [
                b["private_key"], "SERVERPUBKEYFAKE123=", "Address = 10.44.0.9/32",
                "Endpoint = <WAN-IP-OR-DDNS>:51820", "PersistentKeepalive = 25",
            ]),
            b["client_config"],
        )
        check(
            "group_vars snippet complete",
            all(s in b["group_vars_snippet"] for s in ["name: laptop", b["public_key"], b["allowed_ips"]]),
            b["group_vars_snippet"],
        )

        # the private key must never reach the audit log; the pubkey prefix should
        conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
        details = " ".join(str(d[0]) for d in conn.execute("SELECT detail FROM audit_log").fetchall())
        conn.close()
        check("audit excludes private key", b["private_key"] not in details)
        check("audit records pubkey prefix", f"pubkey={b['public_key'][:8]}" in details, details[-200:])

        b2 = c.post("/api/wireguard/generate-peer", json={
            "name": "phone", "allowed_ips": "10.44.0.10/32"}).json()
        check("keypairs unique", b2["private_key"] != b["private_key"] and b2["public_key"] != b["public_key"])
    finally:
        (
            app_settings.wg_enabled, app_settings.wg_interface, app_settings.wg_network,
            app_settings.wg_address, app_settings.wan_iface, t.TOOL_WG,
        ) = orig


def _test_dns(c):
    r = c.get("/api/dns")
    j = r.json()
    check("dns 200", r.status_code == 200, r.text)
    check("dns domain", j["domain"] == "bigblack.lan", str(j["domain"]))
    check("dns forward serial", j["forward"]["serial"] == 12345678, str(j["forward"]))
    fwd_names = {(rec["name"], rec["type"]) for rec in j["forward"]["records"]}
    check("dns forward records", ("printer.bigblack.lan", "A") in fwd_names and ("bigblack.lan", "NS") in fwd_names, str(fwd_names))
    check("dns reverse serial", j["reverse"]["serial"] == 87654321, str(j["reverse"]))
    ptrs = {rec["name"]: rec["rdata"] for rec in j["reverse"]["records"] if rec["type"] == "PTR"}
    check("dns reverse PTR", ptrs.get("1.1.168.192.in-addr.arpa") == "router.bigblack.lan.", str(ptrs))
    # last recorded call: sudo -n /bin/cat <reverse zone> (exact-path rule)
    check("dns cat argv via sudo", recorded[-1] == ("root", ["/bin/cat", os.environ["ROUTERDASH_DNS_REVERSE_ZONE"]]), str(recorded[-1]))


def _test_audit():
    conn = sqlite3.connect(os.environ["ROUTERDASH_DB"])
    rows = conn.execute("SELECT username, action FROM audit_log ORDER BY id").fetchall()
    conn.close()
    actions = [r[1] for r in rows]
    for expected in [
        "login.failure", "login.enrollment-required", "totp.enrolled",
        "login.success", "mfa.failure",
        "firewall.blocklist.add", "firewall.blocklist.add.rejected",
        "firewall.blocklist.remove", "firewall.port-forward.add",
        "firewall.port-forward.delete", "dhcp.lease.expire",
        "dhcp.reservation.add", "dhcp.reservation.remove",
        "stepup.failure", "firewall.kill-switch.on", "firewall.kill-switch.off",
        "account.password.failure", "account.password.changed",
        "account.2fa.reset", "account.sessions.revoke",
        "account.sessions.revoke-others", "wireguard.peer.generated",
        "webauthn.registered", "webauthn.register.failure",
        "mfa.passkey.failure", "webauthn.deleted", "system.reboot",
    ]:
        check(f"audit: {expected}", expected in actions, str(sorted(set(actions))))
    # "nosuchuser" is the claimed name from the unknown-user login probe —
    # failed attempts are audited under the attempted username on purpose.
    check("audit attributed", {r[0] for r in rows if r[0]} == {"admin", "nosuchuser"})


def main():
    try:
        test_parsers()
        test_zone_parser()
        test_metrics()
        test_app()
        print(f"\nALL {PASS} CHECKS PASSED")
    finally:
        shutil.rmtree(TEST_ROOT, ignore_errors=True)


if __name__ == "__main__":
    main()
