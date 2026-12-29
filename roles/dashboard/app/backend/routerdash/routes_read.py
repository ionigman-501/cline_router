"""Read-only router state APIs. Every endpoint requires a full (2FA'd)
session. Data comes from world-readable state files, /proc, `ip -j`, or
fixed-argv sudo through /etc/sudoers.d/routerdash — see tools.py."""

import csv
import io
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from .config import settings
from .db import db
from .metrics import lease_history, rates
from .routes_auth import full_session
from .tools import (
    ToolUnavailable,
    dhcp_leases,
    dhcp_reservations,
    parse_zone,
    protective_shell_active,
    read_port_forwards,
    read_wan_blocklist,
    read_zone_file,
    service_states,
    system_info,
    wan_addresses,
    wg_peers,
    wg_server_pubkey,
)

router = APIRouter(prefix="/api", tags=["status"])


def _unavailable(exc: ToolUnavailable) -> HTTPException:
    return HTTPException(status_code=503, detail=str(exc))


@router.get("/system")
def get_system(session: dict = Depends(full_session)) -> dict:
    return system_info()


@router.get("/system/throughput")
def get_throughput(session: dict = Depends(full_session)) -> dict:
    return rates()


@router.get("/services")
def get_services(session: dict = Depends(full_session)) -> dict:
    return {"services": service_states(settings.services)}


@router.get("/audit")
def get_audit(
    session: dict = Depends(full_session),
    limit: int = Query(default=200, ge=1, le=1000),
) -> dict:
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, username, action, detail, src_ip FROM audit_log"
            " ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {"entries": [dict(row) for row in rows]}


@router.get("/audit.csv")
def get_audit_csv(
    session: dict = Depends(full_session),
    limit: int = Query(default=5000, ge=1, le=50000),
) -> Response:
    with db() as conn:
        rows = conn.execute(
            "SELECT ts, username, action, detail, src_ip FROM audit_log"
            " ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["time_utc", "unix_ts", "username", "action", "detail", "src_ip"])
    for row in rows:
        writer.writerow(
            [
                datetime.fromtimestamp(row["ts"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                row["ts"],
                row["username"] or "",
                row["action"],
                row["detail"] or "",
                row["src_ip"] or "",
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="routerdash-audit.csv"'},
    )


@router.get("/dns")
def get_dns(session: dict = Depends(full_session)) -> dict:
    """Read-only view of the BIND zones managed by the dhcp_dns role."""
    result: dict = {
        "domain": settings.dns_domain or None,
        "forward": None,
        "reverse": None,
    }

    if settings.dns_forward_zone:
        try:
            parsed = parse_zone(
                read_zone_file(settings.dns_forward_zone), settings.dns_domain
            )
            result["forward"] = {"zone": settings.dns_forward_zone, **parsed}
        except ToolUnavailable as exc:
            result["forward"] = {"zone": settings.dns_forward_zone, "error": str(exc)}

    if settings.dns_reverse_zone:
        origin = (
            Path(settings.dns_reverse_zone).name.removeprefix("db.") + ".in-addr.arpa"
        )
        try:
            parsed = parse_zone(read_zone_file(settings.dns_reverse_zone), origin)
            result["reverse"] = {"zone": settings.dns_reverse_zone, **parsed}
        except ToolUnavailable as exc:
            result["reverse"] = {"zone": settings.dns_reverse_zone, "error": str(exc)}

    return result


@router.get("/dhcp/leases")
def get_dhcp_leases(session: dict = Depends(full_session)) -> dict:
    try:
        return {"leases": dhcp_leases()}
    except ToolUnavailable as exc:
        raise _unavailable(exc) from exc


@router.get("/dhcp/reservations")
def get_dhcp_reservations(session: dict = Depends(full_session)) -> dict:
    try:
        return {"reservations": dhcp_reservations()}
    except ToolUnavailable as exc:
        raise _unavailable(exc) from exc


@router.get("/dhcp/history")
def get_dhcp_history(session: dict = Depends(full_session)) -> dict:
    return lease_history()


@router.get("/firewall")
def get_firewall(session: dict = Depends(full_session)) -> dict:
    result: dict = {
        "protective_shell_active": None,
        "blocklist": None,
        "blocklist_error": None,
        "port_forwards": None,
        "port_forwards_error": None,
    }
    result["protective_shell_active"] = protective_shell_active()
    try:
        result["blocklist"] = read_wan_blocklist()
    except ToolUnavailable as exc:
        result["blocklist_error"] = str(exc)
    try:
        result["port_forwards"] = read_port_forwards()
    except ToolUnavailable as exc:
        result["port_forwards_error"] = str(exc)
    return result


@router.get("/wireguard")
def get_wireguard(session: dict = Depends(full_session)) -> dict:
    if not settings.wg_enabled:
        return {"enabled": False, "interface": settings.wg_interface, "peers": []}
    try:
        peers = wg_peers(settings.wg_interface)
    except ToolUnavailable as exc:
        raise _unavailable(exc) from exc
    return {"enabled": True, "interface": settings.wg_interface, "peers": peers}


def _suggest_peer_ip(peers: list[dict]) -> Optional[str]:
    """First free host in the WireGuard network: skips the server's own
    address and every /host already routed to a peer."""
    if not settings.wg_network:
        return None
    try:
        net = ipaddress.ip_network(settings.wg_network, strict=False)
        in_use = set()
        if settings.wg_address:
            in_use.add(ipaddress.ip_address(settings.wg_address.split("/")[0]))
        for peer in peers:
            for allowed in peer.get("allowed_ips", []):
                try:
                    in_use.add(ipaddress.ip_address(allowed.split("/")[0]))
                except ValueError:
                    continue
        for host in net.hosts():
            if host not in in_use:
                return f"{host}/32"
    except ValueError:
        return None
    return None


@router.get("/wireguard/onboarding-info")
def wg_onboarding_info(session: dict = Depends(full_session)) -> dict:
    """Pre-fill data for the peer onboarding helper: server public key,
    listen port, endpoint hint (current WAN address) and a suggested free
    peer IP. Public information only."""
    if not settings.wg_enabled:
        return {"enabled": False}

    info: dict = {
        "enabled": True,
        "interface": settings.wg_interface,
        "listen_port": settings.wg_port,
        "network": settings.wg_network or None,
        "server_public_key": None,
        "endpoint_hint": None,
        "suggest_ip": None,
        "errors": [],
    }

    try:
        info["server_public_key"] = wg_server_pubkey(settings.wg_interface)
    except ToolUnavailable as exc:
        info["errors"].append(str(exc))

    if settings.wan_iface:
        addrs = wan_addresses(settings.wan_iface)
        if addrs:
            info["endpoint_hint"] = f"{addrs[0]}:{settings.wg_port}"

    try:
        info["suggest_ip"] = _suggest_peer_ip(wg_peers(settings.wg_interface))
    except ToolUnavailable as exc:
        info["errors"].append(str(exc))

    return info
