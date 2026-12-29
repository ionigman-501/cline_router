"""Self-service account management: password change, 2FA re-enrollment,
passkey (WebAuthn) management and active-session inspection/revocation.
Everything requires a full (2FA'd) session and is audited. A password
change revokes all OTHER sessions; a 2FA reset additionally revokes them
outright and downgrades the current session to 'enroll' scope so
re-enrollment happens immediately on this device."""

import json
import re
import sqlite3
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from webauthn import (
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from . import passkeys as pk
from .config import settings
from .db import get_user_by_name
from .passkeys import RP_NAME, passkeys_enabled
from .routes_auth import client_ip, full_session
from .security import (
    audit,
    disable_2fa,
    list_user_sessions,
    new_token,
    revoke_other_sessions,
    revoke_session_by_id,
    set_user_password,
    upgrade_session,
    verify_password,
)

router = APIRouter(prefix="/api/account", tags=["account"])

# Mirrors manage.py's MIN_PASSWORD_LENGTH.
MIN_PASSWORD_LENGTH = 10
SESSION_ID_RE = re.compile(r"^[0-9a-f]{16}$")


def _user_or_401(session: dict):
    user = get_user_by_name(session["username"])
    if user is None:
        raise HTTPException(status_code=401, detail="Unknown user")
    return user


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


class RevokeRequest(BaseModel):
    id: Optional[str] = Field(default=None, max_length=16)
    others: bool = False


@router.post("/password")
def change_password(
    body: PasswordChangeRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    user = _user_or_401(session)
    if not verify_password(user["password_hash"], body.current_password):
        audit(session["username"], "account.password.failure", "bad current password", ip)
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=422, detail="New password must differ from the current one")
    set_user_password(session["username"], body.new_password)
    revoked = revoke_other_sessions(int(user["id"]), session["digest"])
    audit(session["username"], "account.password.changed", f"{revoked} other session(s) revoked", ip)
    return {"status": "ok", "sessions_revoked": revoked}


@router.post("/2fa/reset")
def reset_2fa(request: Request, session: dict = Depends(full_session)) -> dict:
    ip = client_ip(request)
    user = _user_or_401(session)
    revoked = revoke_other_sessions(int(user["id"]), session["digest"])
    disable_2fa(session["username"])
    upgrade_session(session["digest"], "enroll")
    audit(
        session["username"],
        "account.2fa.reset",
        f"session downgraded to enroll; {revoked} other session(s) revoked",
        ip,
    )
    return {"status": "ok"}


@router.get("/sessions")
def list_sessions(session: dict = Depends(full_session)) -> dict:
    user = _user_or_401(session)
    return {"sessions": list_user_sessions(int(user["id"]), session["digest"])}


@router.post("/sessions/revoke")
def revoke_sessions(
    body: RevokeRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    ip = client_ip(request)
    user = _user_or_401(session)
    if bool(body.id) == body.others:
        raise HTTPException(status_code=422, detail="Provide exactly one of id or others=true")

    if body.others:
        n = revoke_other_sessions(int(user["id"]), session["digest"])
        audit(session["username"], "account.sessions.revoke-others", f"{n} revoked", ip)
        return {"status": "ok", "revoked": n}

    if not SESSION_ID_RE.match(body.id or ""):
        raise HTTPException(status_code=422, detail="Invalid session id")
    if body.id == session["digest"][:16]:
        raise HTTPException(status_code=400, detail="Use logout to end the current session")
    if not revoke_session_by_id(int(user["id"]), body.id):
        raise HTTPException(status_code=404, detail="No such session")
    audit(session["username"], "account.sessions.revoke", body.id, ip)
    return {"status": "ok", "revoked": 1}


# --- passkeys (WebAuthn) --------------------------------------------------------
# Passkeys are an additional second factor for login MFA. TOTP stays
# mandatory, so deleting every passkey can never lock the account out.
# Registration requires an already-full (2FA'd) session.

# Device labels may contain spaces, unlike DHCP host names.
PASSKEY_NAME_RE = re.compile(r"^[\w .-]{1,64}$")


class PasskeyRegisterOptionsRequest(BaseModel):
    name: str = Field(min_length=1, max_length=64)


class PasskeyRegisterVerifyRequest(BaseModel):
    registration_token: str = Field(min_length=10, max_length=256)
    name: str = Field(default="", max_length=64)
    response: dict


class PasskeyDeleteRequest(BaseModel):
    id: int


def _clean_passkey_name(name: str) -> str:
    name = name.strip()
    return name if PASSKEY_NAME_RE.match(name) else "passkey"


@router.post("/webauthn/register/options")
def webauthn_register_options(
    body: PasskeyRegisterOptionsRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    if not passkeys_enabled():
        raise HTTPException(status_code=404, detail="Passkeys are not configured on this server")
    user = _user_or_401(session)
    name = _clean_passkey_name(body.name)

    token, _digest = new_token()
    options = generate_registration_options(
        rp_id=settings.rp_id,
        rp_name=RP_NAME,
        user_name=user["username"],
        user_id=str(user["id"]).encode(),
        user_display_name=user["username"],
        timeout=120000,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=pk.b64d(c["credential_id"]))
            for c in pk.list_credentials(int(user["id"]))
        ],
    )
    pk.store_challenge(token, options.challenge, int(user["id"]), "reg")
    return {"registration_token": token, "options": json.loads(options_to_json(options))}


@router.post("/webauthn/register/verify")
def webauthn_register_verify(
    body: PasskeyRegisterVerifyRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    if not passkeys_enabled():
        raise HTTPException(status_code=404, detail="Passkeys are not configured on this server")
    ip = client_ip(request)
    user = _user_or_401(session)

    entry = pk.consume_challenge(body.registration_token, "reg")
    if entry is None or entry[0] != int(user["id"]):
        raise HTTPException(status_code=401, detail="Invalid or expired registration challenge")
    challenge = entry[1]

    try:
        verified = verify_registration_response(
            credential=body.response,
            expected_challenge=challenge,
            expected_rp_id=settings.rp_id,
            expected_origin=settings.origin,
        )
    except Exception as exc:
        audit(user["username"], "webauthn.register.failure", str(exc)[:160], ip)
        raise HTTPException(status_code=401, detail="Passkey registration verification failed")

    name = _clean_passkey_name(body.name)
    try:
        pk.store_credential(
            int(user["id"]),
            verified.credential_id,
            verified.credential_public_key,
            verified.sign_count,
            name,
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="This passkey is already registered")

    audit(user["username"], "webauthn.registered", f"name={name}", ip)
    return {"status": "ok", "name": name}


@router.get("/webauthn/credentials")
def webauthn_credentials(session: dict = Depends(full_session)) -> dict:
    user = _user_or_401(session)
    creds = pk.list_credentials(int(user["id"]))
    return {
        "enabled": passkeys_enabled(),
        "passkeys": [
            {
                "id": c["id"],
                "name": c["name"],
                "created_at": c["created_at"],
                "last_used": c["last_used"],
                "sign_count": c["sign_count"],
            }
            for c in creds
        ],
    }


@router.post("/webauthn/credentials/delete")
def webauthn_delete(
    body: PasskeyDeleteRequest,
    request: Request,
    session: dict = Depends(full_session),
) -> dict:
    user = _user_or_401(session)
    ip = client_ip(request)
    if not pk.delete_credential(int(user["id"]), body.id):
        raise HTTPException(status_code=404, detail="No such passkey")
    audit(user["username"], "webauthn.deleted", f"id={body.id}", ip)
    return {"status": "ok"}
