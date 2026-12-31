"""Mutating router APIs.

Every endpoint requires a full (2FA'd) session. The kill switch additionally
requires step-up re-auth (password + live TOTP/backup code) because it cuts
all WAN traffic. All user input is strictly validated here (IP/CIDR/MAC/port/
name allowlists) before it reaches a FIXED argv through the narrow sudoers
rules — nothing is ever passed to a shell. Every action is audited with the
acting user, parameters and source IP."""

import base64
import ipaddress
import re
from typing import Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .config import settings
from .db import get_user_by_name
from .routes_auth import client_ip, full_session
from .security import (
    audit,
    consume_backup_code,
    decrypt_secret,
    login_locked_out,
    record_login_failure,
    verify_password,
    verify_totp,
)
from . import tools
from .tools import (
    ToolError,
    ToolUnavailable,
    dhcp_expire,
    dhcp_reserve,
    dhcp_unreserve,
    port_forward_add,
    port_forward_delete,
    protective_shell_set,
    wan_addresses,
    wan_block_add,
    wan_block_remove,
    wg_server_pubkey,
)

router = APIRouter(prefix="/api", tags=["control"])

# Mirrors dhcp-leases sanitize_name(): letters, digits, '.', '-', '_'.
NAME_RE = re.compile(r"^[\w.-]{1,64}$")
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


# --- validation helpers (raise 422 with a precise message) -------------------

def _ip_or_cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Not a valid IP or CIDR: {value}")


def _ip_only(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Not a valid IP address: {value}")


def _mac(value: str) -> str:
    if not MAC_RE.match(value):
        raise HTTPException(status_code=422, detail=f"Not a valid MAC address: {value}")
    return value.lower()


def _port(value: int) -> int:
    if not 1 <= value <= 65535:
        raise HTTPException(status_code=422, detail=f"Not a valid port: {value}")
    return value


def _name(value: str) -> str:
    if not NAME_RE.match(value):
        raise HTTPException(
            status_code=422,
            detail=f"Not a valid name (letters, digits, '.', '-', '_'; <=64): {value}",
        )
    return value


def _note(value: str) -> str:
    return CONTROL_CHARS_RE.sub("", value)[:128]


# --- step-up re-auth ----------------------------------------------------------

def _stepup(session: dict, password: str, code: str, ip: str) -> None:
    """Require password + live second factor before destructive actions.
    Shares the login rate limiter, so step-up brute force locks out too."""
    user = get_user_by_name(session["username"])
    if user is None or not user["totp_enabled"] or not user["totp_secret_enc"]:
        raise HTTPException(status_code=403, detail="Account is not 2FA-enrolled")

    retry_after = login_locked_out(user["username"], ip)
    if retry_after is not None:
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed attempts. Try again in {retry_after // 60 + 1} min.",
        )

    if not verify_password(user["password_hash"], password):
        record_login_failure(user["username"], ip)
        audit(user["username"], "stepup.failure", "bad password", ip)
        raise HTTPException(status_code=401, detail="Invalid password")

    ok = verify_totp(decrypt_secret(user["totp_secret_enc"]), code)
    if not ok:
        ok = consume_backup_code(int(user["id"]), code)
    if not ok:
        record_login_failure(user["username"], ip)
        audit(user["username"], "stepup.failure", "bad code", ip)
        raise HTTPException(status_code=401, detail="Invalid code")


# --- tool execution wrapper (audit + error mapping) ---------------------------

def _exec(fn, args: tuple, username: str, action: str, ip: str) -> dict:
    try:
        out = fn(*args)
    except ToolError as exc:
        audit(username, f"{action}.rejected", str(exc), ip)
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ToolUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    audit(username, action, " ".join(str(a) for a in args if a), ip)
    return {"status": "ok", "output": (out or "").strip()[:500]}


# --- endpoints -----------------------------------------------------------------

class KillSwitchRequest(BaseModel):
    enabled: bool
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=4, max_length=16)


class RebootRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=4, max_length=16)


@router.post("/system/reboot")
def reboot(
    body: RebootRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    """Reboot the router. Step-up protected; the audit entry is written
    BEFORE the delayed reboot fires so the trail survives the restart."""
    ip = client_ip(request)
    _stepup(session, body.password, body.code, ip)
    audit(session["username"], "system.reboot", "reboot scheduled", ip)
    try:
        tools.reboot_system(settings.reboot_delay)
    except ToolUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {"status": "ok", "message": "Router is rebooting; the dashboard returns in ~1-2 minutes."}


@router.post("/firewall/kill-switch")
def kill_switch(
    body: KillSwitchRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    _stepup(session, body.password, body.code, ip)
    action = f"firewall.kill-switch.{'on' if body.enabled else 'off'}"
    return _exec(protective_shell_set, (body.enabled,), session["username"], action, ip)


class BlocklistRequest(BaseModel):
    action: Literal["add", "remove"]
    target: str = Field(min_length=7, max_length=64)
    note: str = Field(default="", max_length=256)


@router.post("/firewall/blocklist")
def blocklist(
    body: BlocklistRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    target = _ip_or_cidr(body.target)
    if body.action == "add":
        note = _note(body.note)
        return _exec(
            wan_block_add,
            (target, note),
            session["username"],
            "firewall.blocklist.add",
            ip,
        )
    return _exec(
        wan_block_remove, (target,), session["username"], "firewall.blocklist.remove", ip
    )


class PortForwardRequest(BaseModel):
    action: Literal["add", "delete"]
    forward_port: int
    target_ip: str = Field(default="", max_length=64)
    target_port: int = Field(default=0, ge=0, le=65535)
    note: str = Field(default="", max_length=256)


@router.post("/firewall/port-forwards")
def port_forwards(
    body: PortForwardRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    fwd_port = _port(body.forward_port)
    if body.action == "add":
        target_ip = _ip_only(body.target_ip)
        target_port = _port(body.target_port or fwd_port)
        note = _note(body.note)
        return _exec(
            port_forward_add,
            (fwd_port, target_ip, target_port, note),
            session["username"],
            "firewall.port-forward.add",
            ip,
        )
    return _exec(
        port_forward_delete,
        (fwd_port,),
        session["username"],
        "firewall.port-forward.delete",
        ip,
    )


class LeaseExpireRequest(BaseModel):
    target: str = Field(min_length=7, max_length=64)


@router.post("/dhcp/leases/expire")
def lease_expire(
    body: LeaseExpireRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    if MAC_RE.match(body.target):
        target = body.target.lower()
    else:
        target = _ip_only(body.target)
    return _exec(dhcp_expire, (target,), session["username"], "dhcp.lease.expire", ip)


class ReservationRequest(BaseModel):
    action: Literal["reserve", "unreserve"]
    ip: str = Field(default="", max_length=64)
    mac: str = Field(default="", max_length=32)
    name: str = Field(default="", max_length=64)


@router.post("/dhcp/reservations")
def reservations(
    body: ReservationRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    if body.action == "reserve":
        if not (body.ip and body.mac and body.name):
            raise HTTPException(status_code=422, detail="reserve requires ip, mac and name")
        return _exec(
            dhcp_reserve,
            (_ip_only(body.ip), _mac(body.mac), _name(body.name)),
            session["username"],
            "dhcp.reservation.add",
            ip,
        )
    if not body.name:
        raise HTTPException(status_code=422, detail="unreserve requires name")
    return _exec(
        dhcp_unreserve,
        (_name(body.name),),
        session["username"],
        "dhcp.reservation.remove",
        ip,
    )


# --- WireGuard peer onboarding helper -----------------------------------------
# Generates a keypair + config text only. NO live VPN state is touched:
# declarative peers stay in group_vars (Ansible remains the source of truth).
# The private key is returned exactly once and never stored or logged.

def _generate_wg_keypair() -> tuple[str, str]:
    """X25519 keypair in `wg genkey`/`wg pubkey` wire format: OpenSSL stores
    the clamped scalar, so base64(raw private) is wg-genkey-compatible."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(priv_raw).decode(), base64.b64encode(pub_raw).decode()


class GeneratePeerRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    allowed_ips: str = Field(min_length=7, max_length=512)


@router.post("/wireguard/generate-peer")
def generate_peer(
    body: GeneratePeerRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    name = _name(body.name)

    cidrs: list[str] = []
    for part in re.split(r"[,\s]+", body.allowed_ips.strip()):
        if not part:
            continue
        try:
            cidrs.append(str(ipaddress.ip_network(part, strict=False)))
        except ValueError:
            raise HTTPException(
                status_code=422, detail=f"Not a valid IP/CIDR in allowed_ips: {part}"
            )
    if not cidrs or len(cidrs) > 8:
        raise HTTPException(status_code=422, detail="allowed_ips needs 1-8 IP/CIDR entries")
    allowed = ", ".join(cidrs)

    private_key, public_key = _generate_wg_keypair()

    server_pubkey = "<SERVER_PUBLIC_KEY>"
    endpoint = f"<WAN-IP-OR-DDNS>:{settings.wg_port}"
    try:
        server_pubkey = wg_server_pubkey(settings.wg_interface)
        if settings.wan_iface:
            addrs = wan_addresses(settings.wan_iface)
            if addrs:
                endpoint = f"{addrs[0]}:{settings.wg_port}"
    except ToolUnavailable:
        pass  # placeholders stay; onboarding-info surfaces the reason

    dns_line = f"DNS = {settings.lan_ip}" if settings.lan_ip else "# DNS = <lan-ip>"
    lan_only = settings.lan_network or "<lan-network>"

    group_vars_snippet = (
        "# append under wireguard_peers: in group_vars/routers/vault.yml\n"
        "# (edit with: ansible-vault edit group_vars/routers/vault.yml)\n"
        f'  - name: {name}\n'
        f'    public_key: "{public_key}"\n'
        f'    allowed_ips: "{allowed}"\n'
    )
    client_config = (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        f"Address = {cidrs[0]}\n"
        f"{dns_line}\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {server_pubkey}\n"
        f"Endpoint = {endpoint}\n"
        f"AllowedIPs = 0.0.0.0/0        # route-all, or {lan_only} for LAN-only\n"
        "PersistentKeepalive = 25\n"
    )

    audit(
        session["username"],
        "wireguard.peer.generated",
        f"name={name} pubkey={public_key[:8]}… allowed_ips={allowed}",
        ip,
    )
    return {
        "name": name,
        "public_key": public_key,
        "private_key": private_key,
        "allowed_ips": allowed,
        "group_vars_snippet": group_vars_snippet,
        "client_config": client_config,
        "warning": "The private key is shown exactly once and is NOT stored on the router. Copy it now.",
    }
