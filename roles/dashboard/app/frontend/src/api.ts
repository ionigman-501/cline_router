// Thin fetch wrapper for the same-origin JSON API.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init.headers ?? {}),
    },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, detail);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export interface LoginResult {
  status: 'mfa_required' | 'enrollment_required';
  challenge_token?: string;
  webauthn_options?: Record<string, unknown> | null;
}

export interface PasskeyInfo {
  id: number;
  name: string;
  created_at: number;
  last_used: number | null;
  sign_count: number;
}

export interface MeResult {
  username: string;
  scope: 'enroll' | 'full';
  totp_enabled: boolean;
}

export interface TotpSetupResult {
  secret: string;
  otpauth_uri: string;
  qr_svg: string;
  backup_codes: string[];
}

export interface SystemInfo {
  hostname: string;
  uptime_seconds: number;
  loadavg: number[];
  memory: { MemTotal?: number; MemAvailable?: number };
  interfaces: Array<{
    name: string;
    state: string;
    mac: string | null;
    addresses: string[];
    rx_bytes?: number;
    rx_packets?: number;
    tx_bytes?: number;
    tx_packets?: number;
  }>;
  chrony: {
    leap_status?: string;
    stratum?: number;
    system_time_offset_s?: number;
    ref_name?: string;
  } | null;
}

export interface Lease {
  ip_address: string;
  mac_address: string;
  hostname: string;
  starts: string;
  ends: string;
  left: string;
  state: string;
}

export interface Reservation {
  name: string;
  mac: string;
  ip: string;
  source: string;
}

export interface FirewallState {
  protective_shell_active: boolean | null;
  blocklist: Array<{ target: string; note: string }> | null;
  blocklist_error: string | null;
  port_forwards: Array<{
    forward_port: number;
    target_ip: string;
    target_port: number;
    note: string;
  }> | null;
  port_forwards_error: string | null;
}

export interface WireguardPeer {
  public_key: string;
  endpoint: string | null;
  allowed_ips: string[];
  latest_handshake: number | null;
  transfer_rx: number;
  transfer_tx: number;
  persistent_keepalive: string;
}

export interface WireguardState {
  enabled: boolean;
  interface: string;
  peers: WireguardPeer[];
}

export interface ActionResult {
  status: string;
  output?: string;
}

export interface AuditEntry {
  ts: number;
  username: string | null;
  action: string;
  detail: string | null;
  src_ip: string | null;
}

export interface ThroughputPoint {
  ts: number;
  rx: number;
  tx: number;
}

export interface ThroughputResult {
  interval: number;
  series: Record<string, ThroughputPoint[]>;
}

export interface DnsRecord {
  name: string;
  type: string;
  ttl: number | null;
  rdata: string;
}

export interface DnsZoneView {
  zone: string;
  serial?: number | null;
  records?: DnsRecord[];
  error?: string;
}

export interface DnsResult {
  domain: string | null;
  forward: DnsZoneView | null;
  reverse: DnsZoneView | null;
}

export interface ServiceState {
  unit: string;
  state: string;
}

export interface SessionInfo {
  id: string;
  created_at: number;
  last_seen: number;
  expires_at: number;
  src_ip: string | null;
  current: boolean;
}

export interface WgOnboardingInfo {
  enabled: boolean;
  interface?: string;
  listen_port?: number;
  network?: string | null;
  server_public_key?: string | null;
  endpoint_hint?: string | null;
  suggest_ip?: string | null;
  errors?: string[];
}

export interface WgPeerBundle {
  name: string;
  public_key: string;
  private_key: string;
  allowed_ips: string;
  group_vars_snippet: string;
  client_config: string;
  warning: string;
}

export interface LeaseHistoryResult {
  interval_seconds: number;
  retention_days: number;
  points: Array<{ ts: number; count: number }>;
}

export const api = {
  // auth
  login: (username: string, password: string) =>
    request<LoginResult>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  mfa: (challengeToken: string, code: string) =>
    request<{ status: string; username: string }>('/api/auth/mfa', {
      method: 'POST',
      body: JSON.stringify({ challenge_token: challengeToken, code }),
    }),
  totpSetup: () => request<TotpSetupResult>('/api/auth/totp/setup'),
  totpConfirm: (code: string) =>
    request<{ status: string }>('/api/auth/totp/confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  me: () => request<MeResult>('/api/auth/me'),
  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),
  healthz: () => request<{ status: string; version: string }>('/api/healthz'),
  // read-only router state
  system: () => request<SystemInfo>('/api/system'),
  throughput: () => request<ThroughputResult>('/api/system/throughput'),
  audit: (limit = 200) => request<{ entries: AuditEntry[] }>(`/api/audit?limit=${limit}`),
  dhcpLeases: () => request<{ leases: Lease[] }>('/api/dhcp/leases'),
  dhcpReservations: () => request<{ reservations: Reservation[] }>('/api/dhcp/reservations'),
  dhcpHistory: () => request<LeaseHistoryResult>('/api/dhcp/history'),
  firewall: () => request<FirewallState>('/api/firewall'),
  wireguard: () => request<WireguardState>('/api/wireguard'),
  dns: () => request<DnsResult>('/api/dns'),
  services: () => request<{ services: ServiceState[] }>('/api/services'),
  // account self-service
  sessions: () => request<{ sessions: SessionInfo[] }>('/api/account/sessions'),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ status: string; sessions_revoked: number }>('/api/account/password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),
  reset2fa: () => request<{ status: string }>('/api/account/2fa/reset', { method: 'POST' }),
  revokeSession: (id: string | null, others: boolean) =>
    request<{ status: string; revoked: number }>('/api/account/sessions/revoke', {
      method: 'POST',
      body: JSON.stringify({ id, others }),
    }),
  // wireguard onboarding helper (generates config text only — no VPN state)
  wgOnboarding: () => request<WgOnboardingInfo>('/api/wireguard/onboarding-info'),
  generatePeer: (name: string, allowedIps: string) =>
    request<WgPeerBundle>('/api/wireguard/generate-peer', {
      method: 'POST',
      body: JSON.stringify({ name, allowed_ips: allowedIps }),
    }),
  // passkeys (WebAuthn)
  mfaWebauthn: (challengeToken: string, response: Record<string, unknown>) =>
    request<{ status: string; username: string }>('/api/auth/mfa-webauthn', {
      method: 'POST',
      body: JSON.stringify({ challenge_token: challengeToken, response }),
    }),
  passkeyRegisterOptions: (name: string) =>
    request<{ registration_token: string; options: Record<string, unknown> }>(
      '/api/account/webauthn/register/options',
      { method: 'POST', body: JSON.stringify({ name }) },
    ),
  passkeyRegisterVerify: (
    registrationToken: string,
    name: string,
    response: Record<string, unknown>,
  ) =>
    request<{ status: string; name: string }>('/api/account/webauthn/register/verify', {
      method: 'POST',
      body: JSON.stringify({ registration_token: registrationToken, name, response }),
    }),
  passkeys: () =>
    request<{ enabled: boolean; passkeys: PasskeyInfo[] }>('/api/account/webauthn/credentials'),
  passkeyDelete: (id: number) =>
    request<{ status: string }>('/api/account/webauthn/credentials/delete', {
      method: 'POST',
      body: JSON.stringify({ id }),
    }),
  // mutations
  killSwitch: (enabled: boolean, password: string, code: string) =>
    request<ActionResult>('/api/firewall/kill-switch', {
      method: 'POST',
      body: JSON.stringify({ enabled, password, code }),
    }),
  reboot: (password: string, code: string) =>
    request<ActionResult>('/api/system/reboot', {
      method: 'POST',
      body: JSON.stringify({ password, code }),
    }),
  blocklistUpdate: (action: 'add' | 'remove', target: string, note = '') =>
    request<ActionResult>('/api/firewall/blocklist', {
      method: 'POST',
      body: JSON.stringify({ action, target, note }),
    }),
  portForwardUpdate: (
    action: 'add' | 'delete',
    forwardPort: number,
    targetIp = '',
    targetPort = 0,
    note = '',
  ) =>
    request<ActionResult>('/api/firewall/port-forwards', {
      method: 'POST',
      body: JSON.stringify({
        action,
        forward_port: forwardPort,
        target_ip: targetIp,
        target_port: targetPort,
        note,
      }),
    }),
  leaseExpire: (target: string) =>
    request<ActionResult>('/api/dhcp/leases/expire', {
      method: 'POST',
      body: JSON.stringify({ target }),
    }),
  reservationUpdate: (
    action: 'reserve' | 'unreserve',
    fields: { ip?: string; mac?: string; name?: string },
  ) =>
    request<ActionResult>('/api/dhcp/reservations', {
      method: 'POST',
      body: JSON.stringify({
        action,
        ip: fields.ip ?? '',
        mac: fields.mac ?? '',
        name: fields.name ?? '',
      }),
    }),
};

export function formatBytes(n: number | undefined): string {
  if (n === undefined || n === null) return '-';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatAgo(epochSeconds: number | null): string {
  if (!epochSeconds) return 'never';
  const secs = Math.max(0, Math.floor(Date.now() / 1000) - epochSeconds);
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}
