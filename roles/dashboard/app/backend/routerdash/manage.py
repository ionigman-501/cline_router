"""Admin CLI — run on the router as the service user:

    sudo -u routerdash sh -c 'cd /opt/routerdash/app && \
        /opt/routerdash/venv/bin/python -m routerdash.manage <command>'

Commands:
    create-admin USERNAME   create the first admin (forces 2FA enrollment
                            on first login)
    passwd USERNAME         reset a password
    reset-2fa USERNAME      drop TOTP + backup codes (re-enroll on next login)
    revoke-sessions [USER]  kill sessions (all users if USER omitted)
    list-users              show users and their 2FA state
"""

import argparse
import getpass
import sys

from .db import db, get_user_by_name, init_db
from .security import create_user, destroy_user_sessions, disable_2fa, set_user_password

MIN_PASSWORD_LENGTH = 10


def _prompt_password() -> str:
    pw1 = getpass.getpass("Password: ")
    pw2 = getpass.getpass("Confirm:   ")
    if pw1 != pw2:
        sys.exit("Passwords do not match.")
    if len(pw1) < MIN_PASSWORD_LENGTH:
        sys.exit(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    return pw1


def cmd_create_admin(args: argparse.Namespace) -> None:
    if get_user_by_name(args.username):
        sys.exit(f"User '{args.username}' already exists.")
    password = _prompt_password()
    create_user(args.username, password)
    print(f"Created '{args.username}'. 2FA enrollment is forced on first login.")


def cmd_passwd(args: argparse.Namespace) -> None:
    if not get_user_by_name(args.username):
        sys.exit(f"No such user: {args.username}")
    set_user_password(args.username, _prompt_password())
    print("Password updated.")


def cmd_reset_2fa(args: argparse.Namespace) -> None:
    user = get_user_by_name(args.username)
    if not user:
        sys.exit(f"No such user: {args.username}")
    disable_2fa(args.username)
    # Revoke sessions too: an existing session would otherwise keep full
    # access with no second factor enrolled (mirrors POST /api/account/2fa/reset).
    destroy_user_sessions(int(user["id"]))
    print("2FA cleared and all sessions revoked; re-enrollment required at next login.")


def cmd_revoke_sessions(args: argparse.Namespace) -> None:
    with db() as conn:
        if args.username:
            user = get_user_by_name(args.username)
            if not user:
                sys.exit(f"No such user: {args.username}")
            destroy_user_sessions(int(user["id"]))
        else:
            conn.execute("DELETE FROM sessions")
    print("Sessions revoked.")


def cmd_list_users(_args: argparse.Namespace) -> None:
    with db() as conn:
        rows = conn.execute(
            "SELECT username, totp_enabled, disabled, created_at FROM users ORDER BY id"
        ).fetchall()
    if not rows:
        print("No users. Run: manage create-admin <username>")
        return
    for row in rows:
        flags = []
        if row["totp_enabled"]:
            flags.append("2fa")
        else:
            flags.append("2fa-pending")
        if row["disabled"]:
            flags.append("disabled")
        print(f"{row['username']:<24} [{', '.join(flags)}]")


def main() -> None:
    parser = argparse.ArgumentParser(prog="routerdash.manage", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create-admin", help="create the first admin user")
    p.add_argument("username")
    p.set_defaults(func=cmd_create_admin)

    p = sub.add_parser("passwd", help="reset a user's password")
    p.add_argument("username")
    p.set_defaults(func=cmd_passwd)

    p = sub.add_parser("reset-2fa", help="clear 2FA for a user (re-enroll at login)")
    p.add_argument("username")
    p.set_defaults(func=cmd_reset_2fa)

    p = sub.add_parser("revoke-sessions", help="kill sessions")
    p.add_argument("username", nargs="?")
    p.set_defaults(func=cmd_revoke_sessions)

    p = sub.add_parser("list-users", help="list users")
    p.set_defaults(func=cmd_list_users)

    args = parser.parse_args()
    init_db()
    args.func(args)


if __name__ == "__main__":
    main()
