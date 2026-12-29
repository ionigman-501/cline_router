"""Auth API: password login, mandatory TOTP second factor (with optional
WebAuthn/passkey alternative), first-login enrollment, sessions and logout.
2FA is enforced — a user without TOTP enrolled only ever receives an
'enroll'-scoped session that can reach the enrollment endpoints and nothing
else."""

import json

import segno
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from webauthn import (
    generate_authentication_options,
    options_to_json,
    verify_authentication_response,
)
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from . import passkeys as pk
from .config import settings
from .db import db, get_user_by_name
from .passkeys import passkeys_enabled
from .security import (
    SESSION_COOKIE,
    audit,
    clear_login_failures,
    consume_backup_code,
    consume_challenge,
    create_challenge,
    create_session,
    decrypt_secret,
    destroy_session,
    dummy_verify,
    encrypt_secret,
    generate_backup_codes,
    generate_totp,
    get_session,
    login_locked_out,
    record_login_failure,
    store_backup_codes,
    upgrade_session,
    verify_password,
    verify_totp,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class MfaRequest(BaseModel):
    challenge_token: str = Field(min_length=10, max_length=256)
    code: str = Field(min_length=4, max_length=16)


class MfaWebauthnRequest(BaseModel):
    challenge_token: str = Field(min_length=10, max_length=256)
    response: dict


class ConfirmEnrollmentRequest(BaseModel):
    code: str = Field(min_length=4, max_length=16)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=settings.session_absolute_hours * 3600,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )


def current_session(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    session = get_session(token)
    if session is None:
        raise HTTPException(status_code=401, detail="Session expired")
    return session


def full_session(session: dict = Depends(current_session)) -> dict:
    """Dependency for endpoints beyond auth/enrollment (router APIs)."""
    if session["scope"] != "full":
        raise HTTPException(status_code=403, detail="Two-factor enrollment required")
    return session


def enroll_session(request: Request, session: dict = Depends(current_session)) -> dict:
    if session["scope"] != "enroll":
        raise HTTPException(status_code=403, detail="Not an enrollment session")
    return session


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response) -> dict:
    ip = client_ip(request)

    retry_after = login_locked_out(body.username, ip)
    if retry_after is not None:
        audit(body.username, "login.lockout", f"locked out for {retry_after}s", ip)
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed attempts. Try again in {retry_after // 60 + 1} min.",
            headers={"Retry-After": str(retry_after)},
        )

    user = get_user_by_name(body.username)
    if user is None:
        # Equalize timing with the real-password path (anti user-enumeration).
        dummy_verify(body.password)
        record_login_failure(body.username, ip)
        audit(body.username, "login.failure", "unknown user", ip)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if not verify_password(user["password_hash"], body.password):
        record_login_failure(body.username, ip)
        audit(body.username, "login.failure", "bad password", ip)
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if user["disabled"]:
        audit(body.username, "login.failure", "account disabled", ip)
        raise HTTPException(status_code=403, detail="Account disabled")

    clear_login_failures(body.username, ip)

    if not user["totp_enabled"]:
        # 2FA is mandatory: hand out an enrollment-only session.
        token = create_session(int(user["id"]), "enroll", ip)
        _set_cookie(response, token)
        audit(user["username"], "login.enrollment-required", "", ip)
        return {"status": "enrollment_required"}

    challenge = create_challenge(int(user["id"]), ip)
    payload: dict = {"status": "mfa_required", "challenge_token": challenge}

    # Offer a passkey alternative when the account has one registered.
    # Any passkey-side failure must never block the TOTP path.
    if passkeys_enabled() and pk.has_credentials(int(user["id"])):
        try:
            options = generate_authentication_options(
                rp_id=settings.rp_id,
                timeout=120000,
                allow_credentials=[
                    PublicKeyCredentialDescriptor(id=pk.b64d(c["credential_id"]))
                    for c in pk.list_credentials(int(user["id"]))
                ],
                user_verification=UserVerificationRequirement.PREFERRED,
            )
            pk.store_challenge(challenge, options.challenge, int(user["id"]), "auth")
            payload["webauthn_options"] = json.loads(options_to_json(options))
        except Exception:  # pragma: no cover - defensive
            pass

    audit(user["username"], "login.mfa-required", "", ip)
    return payload


@router.post("/mfa")
def mfa(body: MfaRequest, request: Request, response: Response) -> dict:
    ip = client_ip(request)
    user_id = consume_challenge(body.challenge_token)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid or expired challenge — log in again")

    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None or not user["totp_secret_enc"]:
        raise HTTPException(status_code=401, detail="Unknown user")

    ok = verify_totp(decrypt_secret(user["totp_secret_enc"]), body.code)
    used_backup = False
    if not ok:
        used_backup = consume_backup_code(user_id, body.code)
        ok = used_backup

    if not ok:
        record_login_failure(user["username"], ip)
        audit(user["username"], "mfa.failure", "", ip)
        raise HTTPException(status_code=401, detail="Invalid code — log in again")

    token = create_session(user_id, "full", ip)
    _set_cookie(response, token)
    audit(user["username"], "login.success", "backup code used" if used_backup else "", ip)
    return {"status": "ok", "username": user["username"]}


@router.post("/mfa-webauthn")
def mfa_webauthn(body: MfaWebauthnRequest, request: Request, response: Response) -> dict:
    """Passkey alternative to /mfa. A failed attempt consumes only the
    WebAuthn challenge — the TOTP challenge from the same login stays
    usable. Success burns both."""
    if not passkeys_enabled():
        raise HTTPException(status_code=404, detail="Passkeys are not configured")

    ip = client_ip(request)
    entry = pk.consume_challenge(body.challenge_token, "auth")
    if entry is None:
        raise HTTPException(
            status_code=401, detail="Invalid or expired passkey challenge — log in again"
        )
    user_id, challenge = entry

    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None or not user["totp_enabled"] or user["disabled"]:
        raise HTTPException(status_code=401, detail="Unknown user")

    raw_id = body.response.get("rawId") or body.response.get("id") or ""
    try:
        credential_id = base64url_to_bytes(raw_id)
    except Exception:
        credential_id = b""

    cred = pk.find_credential(user_id, credential_id) if credential_id else None
    if cred is None:
        record_login_failure(user["username"], ip)
        audit(user["username"], "mfa.passkey.failure", "unknown credential", ip)
        raise HTTPException(status_code=401, detail="Unknown passkey — log in again")

    try:
        verified = verify_authentication_response(
            credential=body.response,
            expected_challenge=challenge,
            expected_rp_id=settings.rp_id,
            expected_origin=settings.origin,
            credential_public_key=pk.b64d(cred["public_key"]),
            credential_current_sign_count=cred["sign_count"],
        )
    except Exception as exc:
        record_login_failure(user["username"], ip)
        audit(user["username"], "mfa.passkey.failure", str(exc)[:160], ip)
        raise HTTPException(status_code=401, detail="Passkey verification failed — log in again")

    pk.update_credential_use(credential_id, verified.new_sign_count)
    consume_challenge(body.challenge_token)  # burn the TOTP challenge too
    token = create_session(user_id, "full", ip)
    _set_cookie(response, token)
    audit(user["username"], "login.success", "passkey", ip)
    return {"status": "ok", "username": user["username"]}


@router.get("/totp/setup")
def totp_setup(request: Request, session: dict = Depends(enroll_session)) -> dict:
    """Generate a fresh TOTP secret + backup codes for this enrollment
    session and return the provisioning URI, an inline SVG QR code and the
    backup codes (shown exactly once)."""
    user = get_user_by_name(session["username"])
    if user is None:
        raise HTTPException(status_code=401, detail="Unknown user")

    totp = generate_totp()
    secret = totp.secret
    uri = totp.provisioning_uri(name=user["username"], issuer_name=settings.issuer)
    qr_svg = segno.make(uri, error="m").svg_inline()
    if isinstance(qr_svg, bytes):  # segno < 1.7 returned bytes
        qr_svg = qr_svg.decode()

    codes = generate_backup_codes()
    with db() as conn:
        conn.execute(
            "UPDATE users SET totp_secret_enc = ?, totp_enabled = 0,"
            " updated_at = strftime('%s','now') WHERE id = ?",
            (encrypt_secret(secret), int(user["id"])),
        )
    store_backup_codes(int(user["id"]), codes)
    audit(user["username"], "totp.setup", "", client_ip(request))
    return {
        "secret": secret,
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
        "backup_codes": codes,
    }


@router.post("/totp/confirm")
def totp_confirm(
    body: ConfirmEnrollmentRequest,
    request: Request,
    session: dict = Depends(enroll_session),
) -> dict:
    user = get_user_by_name(session["username"])
    if user is None or not user["totp_secret_enc"]:
        raise HTTPException(status_code=400, detail="Call /api/auth/totp/setup first")

    if not verify_totp(decrypt_secret(user["totp_secret_enc"]), body.code):
        audit(user["username"], "totp.confirm-failure", "", client_ip(request))
        raise HTTPException(status_code=401, detail="Invalid code")

    with db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = 1, updated_at = strftime('%s','now')"
            " WHERE id = ?",
            (int(user["id"]),),
        )
    upgrade_session(session["digest"], "full")
    audit(user["username"], "totp.enrolled", "", client_ip(request))
    return {"status": "ok", "username": user["username"]}


@router.post("/logout")
def logout(request: Request, response: Response) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        session = get_session(token)
        if session:
            destroy_session(session["digest"])
            audit(session["username"], "logout", "", client_ip(request))
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "ok"}


@router.get("/me")
def me(session: dict = Depends(current_session)) -> dict:
    user = get_user_by_name(session["username"])
    return {
        "username": session["username"],
        "scope": session["scope"],
        "totp_enabled": bool(user and user["totp_enabled"]),
    }
