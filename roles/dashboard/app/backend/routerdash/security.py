"""Crypto/session primitives: argon2id password hashing, Fernet encryption
of TOTP secrets at rest, random tokens (stored hashed), session lifecycle,
login rate limiting and the audit log."""

import hashlib
import secrets
import time
from typing import Optional

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from .config import settings
from .db import db

SESSION_COOKIE = "routerdash_session"
CHALLENGE_TTL_SECONDS = 300

_hasher = PasswordHasher()
_fernet: Optional[Fernet] = None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is None:
        key = settings.secret_key_file.read_text().strip().encode()
        _fernet = Fernet(key)
    return _fernet


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError):
        return False


_dummy_hash: Optional[str] = None


def dummy_verify(password: str) -> None:
    """Burn argon2-equivalent time when the username does not exist, so
    login response time does not reveal which usernames are valid."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash("timing-equalizer")
    try:
        _hasher.verify(_dummy_hash, password)
    except (VerifyMismatchError, VerificationError):
        pass


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _get_fernet().decrypt(ciphertext.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("secret_key changed; stored TOTP secrets unreadable") from exc


def new_token() -> tuple[str, str]:
    """Return (plaintext token, sha256 hash) — only the hash is stored."""
    token = secrets.token_urlsafe(32)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def now() -> int:
    return int(time.time())


# --- users -----------------------------------------------------------------

def create_user(username: str, password: str) -> int:
    ts = now()
    with db() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, totp_enabled, created_at, updated_at)"
            " VALUES (?, ?, 0, ?, ?)",
            (username, hash_password(password), ts, ts),
        )
        return int(cur.lastrowid)


def set_user_password(username: str, password: str) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE username = ? COLLATE NOCASE",
            (hash_password(password), now(), username),
        )


def disable_2fa(username: str) -> None:
    """Drop the TOTP secret so the next login forces re-enrollment."""
    with db() as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc = NULL, totp_enabled = 0, updated_at = ?"
            " WHERE username = ? COLLATE NOCASE",
            (now(), username),
        )
        conn.execute(
            "DELETE FROM backup_codes WHERE user_id ="
            " (SELECT id FROM users WHERE username = ? COLLATE NOCASE)",
            (username,),
        )


# --- TOTP ------------------------------------------------------------------

def generate_totp() -> pyotp.TOTP:
    return pyotp.TOTP(
        pyotp.random_base32(),
        digits=settings.totp_digits,
        interval=settings.totp_interval,
    )


def verify_totp(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret, digits=settings.totp_digits, interval=settings.totp_interval)
    return totp.verify(code, valid_window=1)


def generate_backup_codes() -> list[str]:
    codes = []
    for _ in range(settings.backup_code_count):
        part1 = secrets.token_hex(2)
        part2 = secrets.token_hex(3)
        codes.append(f"{part1}-{part2}")
    return codes


def store_backup_codes(user_id: int, codes: list[str]) -> None:
    with db() as conn:
        conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
        conn.executemany(
            "INSERT INTO backup_codes (user_id, code_hash, used_at) VALUES (?, ?, NULL)",
            [(user_id, hashlib.sha256(c.replace("-", "").lower().encode()).hexdigest()) for c in codes],
        )


def consume_backup_code(user_id: int, code: str) -> bool:
    normalized = code.replace("-", "").replace(" ", "").lower()
    digest = hashlib.sha256(normalized.encode()).hexdigest()
    with db() as conn:
        cur = conn.execute(
            "UPDATE backup_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
            (now(), user_id, digest),
        )
        return cur.rowcount == 1


# --- sessions --------------------------------------------------------------

def create_session(user_id: int, scope: str, src_ip: Optional[str]) -> str:
    token, digest = new_token()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, scope, created_at, expires_at, last_seen, src_ip)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                digest,
                user_id,
                scope,
                ts,
                ts + settings.session_absolute_hours * 3600,
                ts,
                src_ip,
            ),
        )
    return token


def upgrade_session(digest: str, scope: str) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE sessions SET scope = ? WHERE token_hash = ?", (scope, digest)
        )


def touch_session(digest: str) -> None:
    with db() as conn:
        conn.execute(
            "UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now(), digest)
        )


def get_session(token: str) -> Optional[dict]:
    """Return {user_id, username, scope, digest} for a live session, else
    None. Enforces both idle and absolute expiry; refreshes last_seen.
    Expired rows are swept by housekeeping, not on lookup."""
    digest = token_hash(token)
    ts = now()
    idle_limit = ts - settings.session_idle_minutes * 60
    with db() as conn:
        row = conn.execute(
            "SELECT s.token_hash, s.user_id, s.scope, u.username"
            " FROM sessions s JOIN users u ON u.id = s.user_id"
            " WHERE s.token_hash = ? AND s.expires_at > ? AND s.last_seen > ?"
            " AND u.disabled = 0",
            (digest, ts, idle_limit),
        ).fetchone()
    if row is None:
        return None
    touch_session(digest)
    return {
        "digest": row["token_hash"],
        "user_id": row["user_id"],
        "username": row["username"],
        "scope": row["scope"],
    }


def destroy_session(digest: str) -> None:
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))


def destroy_user_sessions(user_id: int) -> None:
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def list_user_sessions(user_id: int, current_digest: str) -> list[dict]:
    """Active sessions for the account page. The token itself is never
    exposed — rows are keyed by the first 16 hex chars of its hash."""
    with db() as conn:
        rows = conn.execute(
            "SELECT token_hash, created_at, last_seen, expires_at, src_ip"
            " FROM sessions WHERE user_id = ? ORDER BY last_seen DESC",
            (user_id,),
        ).fetchall()
    return [
        {
            "id": row["token_hash"][:16],
            "created_at": row["created_at"],
            "last_seen": row["last_seen"],
            "expires_at": row["expires_at"],
            "src_ip": row["src_ip"],
            "current": row["token_hash"] == current_digest,
        }
        for row in rows
    ]


def revoke_session_by_id(user_id: int, session_id: str) -> bool:
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 16) = ?",
            (user_id, session_id),
        )
        return cur.rowcount > 0


def revoke_other_sessions(user_id: int, current_digest: str) -> int:
    with db() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
            (user_id, current_digest),
        )
        return cur.rowcount


# --- MFA challenges (password OK, TOTP pending) -----------------------------

def create_challenge(user_id: int, src_ip: Optional[str]) -> str:
    token, digest = new_token()
    ts = now()
    with db() as conn:
        conn.execute(
            "INSERT INTO challenges (token_hash, user_id, created_at, expires_at, src_ip)"
            " VALUES (?, ?, ?, ?, ?)",
            (digest, user_id, ts, ts + CHALLENGE_TTL_SECONDS, src_ip),
        )
    return token


def consume_challenge(token: str) -> Optional[int]:
    """Return the user_id for a live challenge and delete it (single use)."""
    digest = token_hash(token)
    with db() as conn:
        row = conn.execute(
            "DELETE FROM challenges WHERE token_hash = ? AND expires_at > ?"
            " RETURNING user_id",
            (digest, now()),
        ).fetchone()
        return int(row["user_id"]) if row else None


# --- login rate limiting ----------------------------------------------------

def record_login_failure(username: str, src_ip: str) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO login_failures (username, src_ip, ts) VALUES (?, ?, ?)",
            (username.lower(), src_ip, now()),
        )
        cutoff = now() - settings.login_lockout_minutes * 60 * 4
        conn.execute("DELETE FROM login_failures WHERE ts < ?", (cutoff,))


def login_locked_out(username: str, src_ip: str) -> Optional[int]:
    """Return seconds until unlock if locked out, else None."""
    cutoff = now() - settings.login_lockout_minutes * 60
    with db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(ts) AS oldest FROM login_failures"
            " WHERE (username = ? OR src_ip = ?) AND ts > ?",
            (username.lower(), src_ip, cutoff),
        ).fetchone()
    if row["n"] >= settings.login_max_failures:
        return max(1, cutoff + settings.login_lockout_minutes * 60 - now())
    return None


def clear_login_failures(username: str, src_ip: str) -> None:
    with db() as conn:
        conn.execute(
            "DELETE FROM login_failures WHERE username = ? OR src_ip = ?",
            (username.lower(), src_ip),
        )


# --- audit ------------------------------------------------------------------

def audit(username: Optional[str], action: str, detail: str = "", src_ip: Optional[str] = None) -> None:
    with db() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, username, action, detail, src_ip) VALUES (?, ?, ?, ?, ?)",
            (now(), username, action, detail[:512], src_ip),
        )
