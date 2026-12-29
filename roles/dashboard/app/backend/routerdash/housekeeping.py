"""Periodic database hygiene, driven by the lease-sampler loop.

Without it, expired sessions, unconsumed MFA/registration challenges and
old login-failure rows accumulate forever. The audit log is pruned past a
configurable retention (default 365 days; 0 keeps it forever). Every
statement is an indexed DELETE — trivial on a router."""

from .config import settings
from .db import db
from .security import now


def run_once() -> dict:
    ts = now()
    removed: dict = {}
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?",
            (ts, ts - settings.session_idle_minutes * 60),
        )
        removed["sessions"] = cur.rowcount
        cur = conn.execute("DELETE FROM challenges WHERE expires_at <= ?", (ts,))
        removed["challenges"] = cur.rowcount
        cur = conn.execute("DELETE FROM webauthn_challenges WHERE expires_at <= ?", (ts,))
        removed["webauthn_challenges"] = cur.rowcount
        cur = conn.execute(
            "DELETE FROM login_failures WHERE ts < ?",
            (ts - settings.login_lockout_minutes * 60 * 4,),
        )
        removed["login_failures"] = cur.rowcount
        if settings.audit_retention_days > 0:
            cur = conn.execute(
                "DELETE FROM audit_log WHERE ts < ?",
                (ts - settings.audit_retention_days * 86400,),
            )
            removed["audit_log"] = cur.rowcount
    return removed
