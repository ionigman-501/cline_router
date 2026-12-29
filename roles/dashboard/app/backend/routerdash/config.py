"""Runtime configuration, read from the environment (templated by Ansible
into /etc/routerdash/routerdash.env)."""

import os
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


class Settings:
    def __init__(self) -> None:
        self.db_path = Path(
            os.environ.get("ROUTERDASH_DB", "/var/lib/routerdash/routerdash.db")
        )
        self.secret_key_file = Path(
            os.environ.get("ROUTERDASH_SECRET_KEY_FILE", "/etc/routerdash/secret_key")
        )
        self.www_dir = Path(os.environ.get("ROUTERDASH_WWW", "/opt/routerdash/www"))
        self.issuer = os.environ.get("ROUTERDASH_ISSUER", "RouterDash")
        self.session_idle_minutes = _int("ROUTERDASH_SESSION_IDLE_MINUTES", 30)
        self.session_absolute_hours = _int("ROUTERDASH_SESSION_ABSOLUTE_HOURS", 12)
        self.login_max_failures = _int("ROUTERDASH_LOGIN_MAX_FAILURES", 5)
        self.login_lockout_minutes = _int("ROUTERDASH_LOGIN_LOCKOUT_MINUTES", 15)
        self.hsts_max_age = _int("ROUTERDASH_HSTS_MAX_AGE", 31536000)
        # WireGuard visibility (read-only status comes from `wg show dump`).
        self.wg_enabled = os.environ.get("ROUTERDASH_WG_ENABLED", "false").lower() in (
            "1",
            "true",
            "yes",
        )
        self.wg_interface = os.environ.get("ROUTERDASH_WG_INTERFACE", "wg0")
        # WireGuard onboarding helper context (all optional; empty disables
        # the respective convenience feature).
        self.wg_port = _int("ROUTERDASH_WG_PORT", 51820)
        self.wg_network = os.environ.get("ROUTERDASH_WG_NETWORK", "")
        self.wg_address = os.environ.get("ROUTERDASH_WG_ADDRESS", "")
        self.wan_iface = os.environ.get("ROUTERDASH_WAN_IFACE", "")
        self.lan_ip = os.environ.get("ROUTERDASH_LAN_IP", "")
        self.lan_network = os.environ.get("ROUTERDASH_LAN_NETWORK", "")
        # DNS zone view (read-only). Paths are exact-pinned in sudoers;
        # empty means the dhcp_dns role is not in use -> feature disabled.
        self.dns_domain = os.environ.get("ROUTERDASH_DNS_DOMAIN", "")
        self.dns_forward_zone = os.environ.get("ROUTERDASH_DNS_FORWARD_ZONE", "")
        self.dns_reverse_zone = os.environ.get("ROUTERDASH_DNS_REVERSE_ZONE", "")
        # systemd units shown on the Overview health strip (comma-separated).
        self.services = [
            s.strip()
            for s in os.environ.get("ROUTERDASH_SERVICES", "").split(",")
            if s.strip()
        ]
        # DHCP lease-history sampler (persisted to SQLite).
        self.lease_sample_minutes = _int("ROUTERDASH_LEASE_SAMPLE_MINUTES", 5)
        self.lease_history_days = _int("ROUTERDASH_LEASE_HISTORY_DAYS", 7)
        # Audit log retention for the housekeeping sweep; 0 keeps forever.
        self.audit_retention_days = _int("ROUTERDASH_AUDIT_RETENTION_DAYS", 365)
        # Delay before `systemctl reboot` fires, so the HTTP response reaches
        # the browser first.
        try:
            self.reboot_delay = float(os.environ.get("ROUTERDASH_REBOOT_DELAY", "1.5"))
        except ValueError:
            self.reboot_delay = 1.5
        # WebAuthn/passkeys (additional second factor). Both must be set to
        # enable; rp_id is the dashboard hostname, origin the full https URL
        # browsers use (passkeys only work via the DNS name, not the IP).
        self.rp_id = os.environ.get("ROUTERDASH_RP_ID", "")
        self.origin = os.environ.get("ROUTERDASH_ORIGIN", "")
        # TOTP parameters (RFC 6238): 6 digits, 30 s step.
        self.totp_digits = 6
        self.totp_interval = 30
        self.backup_code_count = 8


settings = Settings()
