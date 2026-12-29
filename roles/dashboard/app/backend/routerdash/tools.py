"""Read-only access to router state.

Two data paths, both unprivileged:
  * world-readable state files (/etc/wan_blocklist.conf, /etc/port_forward.conf)
    and /proc + `ip -j` for system/network facts;
  * `sudo -n` with FIXED argv through the narrow rules in
    /etc/sudoers.d/routerdash (protective_shell status, wg show dump,
    dhcp-leases as _kea). No user input ever reaches an argv.

The text parsers match the exact output formats of the tools deployed by
the firewall / dhcp_dns roles (see their sources)."""

import json
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

WAN_BLOCKLIST_FILE = Path("/etc/wan_blocklist.conf")
PORT_FORWARD_FILE = Path("/etc/port_forward.conf")
PROC_NET_DEV = Path("/proc/net/dev")

TOOL_PROTECTIVE_SHELL = "/usr/local/sbin/protective_shell"
TOOL_DHCP_LEASES = "/usr/local/sbin/dhcp-leases"
TOOL_WG = "/usr/sbin/wg"

SUBPROCESS_TIMEOUT = 10


class ToolUnavailable(Exception):
    """Raised when a wrapped tool/socket is missing or sudo fails."""


class ToolError(ToolUnavailable):
    """Raised when a tool ran but rejected the operation (exit != 0).
    Subclasses ToolUnavailable so read paths keep degrading gracefully,
    while write paths can map it to 409 instead of 503."""


TOOL_WAN_BLOCK = "/usr/local/sbin/wan_block"
TOOL_PORT_FORWARD = "/usr/local/sbin/port_forward"
TOOL_SYSTEMCTL = "/usr/bin/systemctl"


def _run(argv: list[str], sudo_user: Optional[str] = None) -> str:
    if sudo_user is not None:
        argv = ["sudo", "-n", *(["-u", sudo_user] if sudo_user != "root" else []), *argv]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise ToolUnavailable(f"{argv[0]}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:300]
        raise ToolError(detail or f"{' '.join(argv)} exited {proc.returncode}")
    return proc.stdout


# --- generic fixed-width table parsing --------------------------------------

def parse_table_by_headers(output: str, headers: list[str]) -> list[dict]:
    """Parse the tools' ljust'd, 2-space-joined tables using the header
    line's column offsets (cells like 'IP ADDRESS' contain spaces, and
    timestamp columns contain spaces, so whitespace splitting is unsafe)."""
    lines = output.splitlines()
    hidx = next((i for i, ln in enumerate(lines) if ln.startswith(headers[0])), None)
    if hidx is None:
        return []
    header = lines[hidx]
    starts = []
    pos = 0
    for h in headers:
        idx = header.find(h, pos)
        if idx < 0:
            return []
        starts.append(idx)
        pos = idx + len(h)

    rows: list[dict] = []
    for line in lines[hidx + 1:]:
        stripped = line.strip()
        if not stripped or set(stripped) == {"-"} or stripped.startswith("("):
            if stripped.startswith("("):
                break
            continue
        values = []
        for k, start in enumerate(starts):
            end = starts[k + 1] if k + 1 < len(starts) else len(line)
            values.append(line[start:end].strip())
        rows.append(dict(zip([h.lower().replace(" ", "_") for h in headers], values)))
    return rows


# --- firewall state files ----------------------------------------------------

def parse_wan_blocklist(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        target, _, note = line.partition("#")
        entries.append({"target": target.strip(), "note": note.strip()})
    return entries


def parse_port_forwards(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        spec, _, note = line.partition("#")
        parts = spec.split()
        if len(parts) < 3:
            continue
        entries.append(
            {
                "forward_port": int(parts[0]),
                "target_ip": parts[1],
                "target_port": int(parts[2]),
                "note": note.strip(),
            }
        )
    return entries


def read_wan_blocklist() -> list[dict]:
    if not WAN_BLOCKLIST_FILE.is_file():
        raise ToolUnavailable(f"{WAN_BLOCKLIST_FILE} missing (firewall role not applied?)")
    return parse_wan_blocklist(WAN_BLOCKLIST_FILE.read_text())


def read_port_forwards() -> list[dict]:
    if not PORT_FORWARD_FILE.is_file():
        raise ToolUnavailable(f"{PORT_FORWARD_FILE} missing (firewall role not applied?)")
    return parse_port_forwards(PORT_FORWARD_FILE.read_text())


def protective_shell_active() -> Optional[bool]:
    """True/False from 'protective_shell status'; None if unavailable.
    The status line is 'protective_shell: ACTIVE ...' or '... INACTIVE ...'."""
    if not Path(TOOL_PROTECTIVE_SHELL).is_file():
        return None
    try:
        out = _run([TOOL_PROTECTIVE_SHELL, "status"], sudo_user="root")
    except ToolUnavailable:
        return None
    first = out.splitlines()[0] if out.splitlines() else ""
    if "INACTIVE" in first:
        return False
    return "ACTIVE" in first or None


# --- DHCP (via dhcp-leases as _kea) ------------------------------------------

LEASE_HEADERS = ["IP ADDRESS", "MAC ADDRESS", "HOSTNAME", "STARTS", "ENDS", "LEFT", "STATE"]
RESERVATION_HEADERS = ["NAME", "MAC", "IP", "SOURCE"]


def dhcp_leases() -> list[dict]:
    if not Path(TOOL_DHCP_LEASES).is_file():
        raise ToolUnavailable("dhcp-leases tool missing (dhcp_dns role not applied?)")
    out = _run([TOOL_DHCP_LEASES, "--list"], sudo_user="_kea")
    return parse_table_by_headers(out, LEASE_HEADERS)


def dhcp_reservations() -> list[dict]:
    if not Path(TOOL_DHCP_LEASES).is_file():
        raise ToolUnavailable("dhcp-leases tool missing (dhcp_dns role not applied?)")
    out = _run([TOOL_DHCP_LEASES, "--show-reservations"], sudo_user="_kea")
    return parse_table_by_headers(out, RESERVATION_HEADERS)


# --- mutations (fixed argv; ALL inputs validated in routes_write) ------------

def _require_tool(path: str) -> None:
    if not Path(path).is_file():
        raise ToolUnavailable(f"{path} missing (role not applied?)")


def protective_shell_set(active: bool) -> str:
    _require_tool(TOOL_PROTECTIVE_SHELL)
    return _run([TOOL_PROTECTIVE_SHELL, "on" if active else "off"], sudo_user="root")


def wan_block_add(target: str, note: str = "") -> str:
    _require_tool(TOOL_WAN_BLOCK)
    argv = [TOOL_WAN_BLOCK, "add", target]
    if note:
        argv += ["--note", note]
    return _run(argv, sudo_user="root")


def wan_block_remove(target: str) -> str:
    _require_tool(TOOL_WAN_BLOCK)
    return _run([TOOL_WAN_BLOCK, "remove", target], sudo_user="root")


def port_forward_add(fwd_port: int, target_ip: str, target_port: int, note: str = "") -> str:
    _require_tool(TOOL_PORT_FORWARD)
    argv = [TOOL_PORT_FORWARD, "add", str(fwd_port), target_ip, str(target_port)]
    if note:
        argv += ["--note", note]
    return _run(argv, sudo_user="root")


def port_forward_delete(fwd_port: int) -> str:
    _require_tool(TOOL_PORT_FORWARD)
    return _run([TOOL_PORT_FORWARD, "delete", str(fwd_port)], sudo_user="root")


def dhcp_expire(target: str) -> str:
    _require_tool(TOOL_DHCP_LEASES)
    return _run([TOOL_DHCP_LEASES, "--expire", target], sudo_user="_kea")


def dhcp_reserve(ip: str, mac: str, name: str) -> str:
    _require_tool(TOOL_DHCP_LEASES)
    return _run([TOOL_DHCP_LEASES, "--reserve", ip, mac, name], sudo_user="_kea")


def dhcp_unreserve(target: str) -> str:
    _require_tool(TOOL_DHCP_LEASES)
    return _run([TOOL_DHCP_LEASES, "--unreserve", target], sudo_user="_kea")


def reboot_system(delay_seconds: float) -> None:
    """Schedule `systemctl reboot` after a short delay so the HTTP response
    reaches the browser before systemd tears everything down. Existence is
    validated up-front; the (post-response) failure path lands in the
    journal. Exact-argv sudoers rule: '/usr/bin/systemctl reboot'."""
    _require_tool(TOOL_SYSTEMCTL)

    def _fire() -> None:
        time.sleep(max(0.0, delay_seconds))
        try:
            _run([TOOL_SYSTEMCTL, "reboot"], sudo_user="root")
        except Exception:  # journal-only: the request is long gone
            pass

    threading.Thread(target=_fire, daemon=True, name="reboot").start()


# --- DNS zone files (read-only) ------------------------------------------------
# Zone files are 0640 root:bind, so reads go through `sudo /bin/cat <path>`.
# The sudoers rule pins the EXACT paths (templated from dns_domain /
# dns_reverse_zone), which is the real security boundary: even a tampered
# environment file cannot make sudo cat anything else.

TOOL_CAT = "/bin/cat"


def read_zone_file(path: str) -> str:
    if not path.startswith("/"):
        raise ToolUnavailable(f"refusing relative zone path: {path}")
    return _run([TOOL_CAT, path], sudo_user="root")


def _strip_comment(line: str) -> str:
    out = []
    in_quotes = False
    for ch in line:
        if ch == '"':
            in_quotes = not in_quotes
        if ch == ";" and not in_quotes:
            break
        out.append(ch)
    return "".join(out)


def parse_zone(text: str, origin: str) -> dict:
    """Pragmatic parser for the simple managed zone format the dhcp_dns role
    templates: comments, $TTL/$ORIGIN, multi-line parenthesized SOA and
    'name [ttl] [class] TYPE rdata' records. Not a full RFC 1035 parser."""
    origin = (origin or "").rstrip(".")
    default_ttl = None
    serial = None
    records = []

    # Join parenthesized continuations into logical lines, remembering
    # whether each group started with whitespace — in zone syntax a leading
    # whitespace is what "inherit the previous owner name" means, and owner
    # names in reverse zones are bare digits ("1", "50"), so a
    # "first token is a digit => it's a TTL" heuristic would misparse them.
    logical: list[tuple[bool, str]] = []
    buf = ""
    buf_ws = False
    depth = 0
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if depth == 0 and not buf:
            buf_ws = line[:1].isspace()
        depth += line.count("(") - line.count(")")
        buf = f"{buf} {line}".strip()
        if depth <= 0:
            depth = max(depth, 0)
            if buf:
                logical.append((buf_ws, buf.replace("(", " ").replace(")", " ")))
            buf = ""
            buf_ws = False
    if buf:
        logical.append((buf_ws, buf.replace("(", " ").replace(")", " ")))

    last_name = "@"
    for starts_ws, line in logical:
        tokens = line.split()
        if not tokens:
            continue
        upper0 = tokens[0].upper()
        if upper0 == "$TTL":
            if len(tokens) > 1 and tokens[1].isdigit():
                default_ttl = int(tokens[1])
            continue
        if upper0 == "$ORIGIN":
            if len(tokens) > 1:
                origin = tokens[1].rstrip(".")
            continue

        idx = 0
        if starts_ws or upper0 == "IN":
            name = last_name
        else:
            name = tokens[0]
            idx = 1
        last_name = name

        ttl = None
        if idx < len(tokens) and tokens[idx].isdigit():
            ttl = int(tokens[idx])
            idx += 1
        if idx < len(tokens) and tokens[idx].upper() in ("IN", "CH", "HS"):
            idx += 1
        if idx >= len(tokens):
            continue
        rtype = tokens[idx].upper()
        idx += 1
        rdata = " ".join(tokens[idx:])

        if name == "@":
            fqdn = origin
        elif name.endswith("."):
            fqdn = name.rstrip(".")
        else:
            fqdn = f"{name}.{origin}" if origin else name

        if rtype == "SOA":
            parts = rdata.split()
            for p in parts[2:]:
                if p.isdigit():
                    serial = int(p)
                    break
            continue

        records.append(
            {
                "name": fqdn,
                "type": rtype,
                "ttl": ttl if ttl is not None else default_ttl,
                "rdata": rdata,
            }
        )

    return {"serial": serial, "records": records}


# --- WireGuard ----------------------------------------------------------------

def wg_peers(interface: str) -> list[dict]:
    """Parse `wg show <iface> dump` (tab-separated). The first line holds the
    server's PRIVATE key — it is parsed for the listen port only and never
    returned."""
    if shutil.which("wg") is None and not Path(TOOL_WG).is_file():
        raise ToolUnavailable("wg not installed")
    iface = re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface)
    if not iface:
        raise ToolUnavailable(f"invalid interface name: {interface}")
    out = _run([TOOL_WG, "show", iface.group(0), "dump"], sudo_user="root")
    lines = [ln for ln in out.splitlines() if ln.strip()]
    if not lines:
        raise ToolUnavailable(f"no such WireGuard interface: {interface}")

    peers = []
    for line in lines[1:]:  # skip device line (contains the private key)
        f = line.split("\t")
        # real `wg show dump` peer lines: pubkey, preshared, endpoint,
        # allowed-ips, latest-handshake, transfer-rx, transfer-tx,
        # persistent-keepalive = 8 tab-separated fields
        if len(f) < 8:
            continue
        handshake = int(f[4]) if f[4].isdigit() else None
        peers.append(
            {
                "public_key": f[0],
                "endpoint": None if f[2] == "(none)" else f[2],
                "allowed_ips": [] if f[3] == "(none)" else f[3].split(","),
                "latest_handshake": handshake,
                "transfer_rx": int(f[5]) if f[5].isdigit() else 0,
                "transfer_tx": int(f[6]) if f[6].isdigit() else 0,
                "persistent_keepalive": f[7],
            }
        )
    return peers


def wg_server_pubkey(interface: str) -> str:
    """`sudo wg show <iface> pubkey` — public information only, exact-argv
    sudoers rule."""
    iface = re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface)
    if not iface:
        raise ToolUnavailable(f"invalid interface name: {interface}")
    out = _run([TOOL_WG, "show", iface.group(0), "pubkey"], sudo_user="root")
    key = out.strip()
    if not key:
        raise ToolUnavailable("empty pubkey response")
    return key


def wan_addresses(interface: str) -> list[str]:
    """Global-scope IPv4 addresses of an interface via unprivileged `ip -j`.
    Empty list on any failure (interface down/absent)."""
    iface = re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", interface)
    if not iface:
        return []
    try:
        out = _run(["ip", "-j", "addr", "show", "dev", iface.group(0)])
        data = json.loads(out)
    except (ToolUnavailable, json.JSONDecodeError):
        return []
    addrs = []
    for entry in data:
        for a in entry.get("addr_info", []):
            if a.get("family") == "inet" and a.get("scope") == "global":
                addrs.append(a["local"])
    return addrs


# --- systemd service health (no privileges needed) ---------------------------

UNIT_RE = re.compile(r"^[A-Za-z0-9@_.\-]{1,128}$")


def service_states(units: list[str]) -> list[dict]:
    """`systemctl is-active` per unit. Unlike _run, a non-zero exit is the
    normal answer here (3 = inactive, 4 = unknown unit), so stdout is taken
    as-is; any failure degrades to 'unknown'."""
    results = []
    for unit in units:
        unit = unit.strip()
        if not unit or not UNIT_RE.match(unit):
            continue
        state = "unknown"
        try:
            proc = subprocess.run(
                ["systemctl", "is-active", unit],
                capture_output=True,
                text=True,
                timeout=SUBPROCESS_TIMEOUT,
                check=False,
            )
            if proc.stdout.strip():
                state = proc.stdout.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        results.append({"unit": unit, "state": state})
    return results


# --- system facts (no privileges needed) --------------------------------------

def _proc_net_dev() -> dict[str, dict]:
    counters = {}
    if not PROC_NET_DEV.is_file():
        return counters
    for line in PROC_NET_DEV.read_text().splitlines()[2:]:
        name, _, rest = line.partition(":")
        fields = rest.split()
        if len(fields) >= 16:
            counters[name.strip()] = {
                "rx_bytes": int(fields[0]),
                "rx_packets": int(fields[1]),
                "tx_bytes": int(fields[8]),
                "tx_packets": int(fields[9]),
            }
    return counters


def system_info() -> dict:
    uptime_s = 0.0
    try:
        uptime_s = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, IndexError, ValueError):
        pass

    load = []
    try:
        load = [float(x) for x in Path("/proc/loadavg").read_text().split()[:3]]
    except (OSError, ValueError):
        pass

    mem = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            if key in ("MemTotal", "MemAvailable"):
                mem[key] = int(rest.strip().split()[0]) * 1024  # kB -> bytes
    except (OSError, ValueError, IndexError):
        pass

    interfaces = []
    counters = _proc_net_dev()
    try:
        links = {l["ifindex"]: l for l in json.loads(_run(["ip", "-j", "link", "show"]))}
        addrs = json.loads(_run(["ip", "-j", "addr", "show"]))
        for addr in addrs:
            link = links.get(addr["ifindex"], {})
            interfaces.append(
                {
                    "name": addr["ifname"],
                    "state": link.get("operstate", "unknown"),
                    "mac": link.get("address"),
                    "addresses": [
                        f"{a['local']}/{a['prefixlen']}"
                        for a in addr.get("addr_info", [])
                        if a.get("scope") != "link"
                    ],
                    **(counters.get(addr["ifname"], {})),
                }
            )
    except (ToolUnavailable, json.JSONDecodeError, KeyError):
        for name, c in counters.items():
            interfaces.append({"name": name, "state": "unknown", "mac": None, "addresses": [], **c})

    chrony = None
    if shutil.which("chronyc"):
        try:
            tracking = json.loads(_run(["chronyc", "-j", "tracking"]))
            chrony = {
                "leap_status": tracking.get("Leap status"),
                "stratum": tracking.get("Stratum"),
                "system_time_offset_s": tracking.get("System time"),
                "ref_name": tracking.get("Ref name"),
            }
        except (ToolUnavailable, json.JSONDecodeError):
            pass

    return {
        "hostname": socket.gethostname(),
        "uptime_seconds": uptime_s,
        "loadavg": load,
        "memory": mem,
        "interfaces": interfaces,
        "chrony": chrony,
    }
