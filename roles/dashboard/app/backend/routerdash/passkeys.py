"""WebAuthn/passkey support: an ADDITIONAL second factor.

TOTP enrollment stays mandatory, so a lost or broken passkey can never lock
an account out — the authenticator app (or a backup code) always works.
Passkeys only function via the dashboard DNS name (rp_id), not the raw IP.

Challenge storage is separate from the TOTP challenges on purpose: a failed
passkey attempt consumes only the WebAuthn challenge, leaving the TOTP path
for the same login usable."""

import base64
import sqlite3
from typing import Optional

from .config import settings
from .db import db
from .security import now, token_hash

CHALLENGE_TTL_SECONDS = 300
RP_NAME = "RouterDash"


def passkeys_enabled() -> bool:
    return bool(settings.rp_id and settings.origin)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(data: str) -> bytes:
    return base64.b64decode(data)


# --- challenges ----------------------------------------------------------------

def store_challenge(token_plain: str, challenge: bytes, user_id: int, purpose: str) -> None:
    with db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO webauthn_challenges"
            " (token_hash, challenge, user_id, purpose, expires_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                f"{token_hash(token_plain)}:{purpose}",
                b64e(challenge),
                user_id,
                purpose,
                now() + CHALLENGE_TTL_SECONDS,
            ),
        )


def consume_challenge(token_plain: str, purpose: str) -> Optional[tuple[int, bytes]]:
    """Single-use: returns (user_id, challenge bytes) and deletes the row."""
    key = f"{token_hash(token_plain)}:{purpose}"
    with db() as conn:
        row = conn.execute(
            "DELETE FROM webauthn_challenges"
            " WHERE token_hash = ? AND purpose = ? AND expires_at > ?"
            " RETURNING challenge, user_id",
            (key, purpose, now()),
        ).fetchone()
    if row is None:
        return None
    return int(row["user_id"]), b64d(row["challenge"])


# --- credentials -----------------------------------------------------------------

def list_credentials(user_id: int) -> list[dict]:
    with db() as conn:
        rows = conn.execute(
            "SELECT id, credential_id, sign_count, name, created_at, last_used"
            " FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at",
            (user_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def has_credentials(user_id: int) -> bool:
    with db() as conn:
        row = conn.execute(
            "SELECT 1 FROM webauthn_credentials WHERE user_id = ? LIMIT 1", (user_id,)
        ).fetchone()
    return row is not None


def find_credential(user_id: int, credential_id: bytes) -> Optional[sqlite3.Row]:
    with db() as conn:
        return conn.execute(
            "SELECT * FROM webauthn_credentials WHERE user_id = ? AND credential_id = ?",
            (user_id, b64e(credential_id)),
        ).fetchone()


def store_credential(
    user_id: int, credential_id: bytes, public_key: bytes, sign_count: int, name: str
) -> None:
    """Raises sqlite3.IntegrityError when the credential is already enrolled
    (by this or another user) — routes map that to 409."""
    with db() as conn:
        conn.execute(
            "INSERT INTO webauthn_credentials"
            " (user_id, credential_id, public_key, sign_count, name, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, b64e(credential_id), b64e(public_key), sign_count, name[:64], now()),
        )


def update_credential_use(credential_id: bytes, new_sign_count: int) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE webauthn_credentials SET sign_count = ?, last_used = ?"
            " WHERE credential_id = ?",
            (new_sign_count, now(), b64e(credential_id)),
        )


def delete_credential(user_id: int, credential_db_id: int) -> bool:
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?",
            (credential_db_id, user_id),
        )
        return cur.rowcount > 0
