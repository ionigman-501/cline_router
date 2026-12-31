
![Network diagram](images/mascot.png)

# Ibex Scimitar — Debian GNU/Linux router managed by Ansible

Configuration management for a standalone x86-64 router running Debian GNU/Linux Trixie











## What it configures

| Role | Purpose |
|---|---|
| `common` | Base packages |
| `network` | `/etc/network/interfaces` — WAN (DHCP or static) + LAN |
| `firewall` | `nftables` — stateful drop-by-default filter, NAT/masquerade, rate-limited SSH, drop logging |
| `dhcp_dns` | `bind9` + `kea-dhcp4-server` — authoritative DNS for the LAN domain and DHCP with static leases |
| `wireguard` | Remote-access VPN on `wg0`, with auto-generated or supplied keys, and NAT for VPN clients |
| `dashboard` | RouterDash — LAN-only HTTPS web dashboard, self-contained in `roles/dashboard/` (see its README) |

## Layout

```
ansible.cfg                 # project defaults
requirements.yml            # ansible-galaxy collections (ansible.posix, community.general)
inventory/hosts.yml         # the router host
group_vars/routers/         # main.yml (shared tunables, committed), vault.yml
                            # (encrypted, git-ignored), vault.yml.example template
site.yml                    # main playbook
roles/                      # common, network, firewall, dhcp_dns, wireguard
```

## Control-node setup

Get ansible up and running on your control node first:

```bash
# In WSL2 / Debian / Ubuntu
sudo apt install ansible
# or: pipx install ansible

# From the repo root:
ansible-galaxy collection install -r requirements.yml
```

## Vault setup (required, once per clone)

Host-identifying values and secrets — interface names, MAC addresses, SSH
users/allowed networks, WireGuard keys and peers — are **not** in the repo.
They live in `group_vars/routers/vault.yml`, an `ansible-vault`-encrypted,
git-ignored file. Without it the playbook fails with undefined-variable
errors. Create it from the committed template:

```bash
cp group_vars/routers/vault.yml.example group_vars/routers/vault.yml
$EDITOR group_vars/routers/vault.yml        # fill in your real values
ansible-vault encrypt group_vars/routers/vault.yml
```

Vault password handling — pick one:

```bash
# A) password file (recommended for day-to-day use; .vault-pass is git-ignored)
echo 'your-vault-password' > .vault-pass && chmod 600 .vault-pass
export ANSIBLE_VAULT_PASSWORD_FILE=.vault-pass   # e.g. in ~/.bashrc

# B) prompt on every command
ansible-playbook site.yml --ask-vault-pass
```

With option A exported, every command below works unchanged. With option B,
add `--ask-vault-pass` (or `--vault-password-file .vault-pass`) to every
`ansible` / `ansible-playbook` invocation.

Day-2 operations:

```bash
ansible-vault edit group_vars/routers/vault.yml    # edit in place
ansible-vault view group_vars/routers/vault.yml    # read-only
ansible-vault rekey group_vars/routers/vault.yml   # change the password
```

> **Never commit `vault.yml` — not even encrypted** (this repo is public).
> Back up your vault password and the decrypted values somewhere safe: the
> template documents the schema, but your actual values exist only in this
> file.

## Target-node bootstrap

1. Install Debian 13 minimal (netinst, no desktop, SSH server enabled).
2. Note the interface names: `ip link` (typically `enp2s0f0` / `eno1` / etc).
3. Set the LAN IP scheme in `group_vars/routers/main.yml`, and the interface
   names / MAC addresses in the vault (`group_vars/routers/vault.yml`).
4. Point `ansible_host` in `inventory/hosts.yml` at the machine's IP address.
5. create the `ansible_user` which you'll note in `inventory/hosts.yml`.
6. Make sure that the `ansible_user` can ssh to the target with publickey auth, and with passwordless sudo (see various ansible bootstrap guides for info).
The default configuration is looking for `.ssh/ansible` as an identity file / private key as a hint.
7. First run:

```bash
ansible-playbook site.yml --check --diff   # dry run
ansible-playbook site.yml                  # apply
```

> **Warning:** the `network` role rewrites `/etc/network/interfaces` and the
> `firewall` role enables a drop-default firewall. If you manage the box over
> the interface being reconfigured, use a console/IPMI/physical session for the
> first apply, or run with `--tags common` first and review the rendered
> configs with `--check --diff`.
>
> **Lockout checks before the first apply:** SSH defaults to key-only
> (`ssh_password_authentication: false`, `ssh_permit_root_login: "no"`) —
> populate `ssh_authorized_keys` in the vault first. The firewall only
> accepts SSH from the LAN, WireGuard, and `ssh_allowed_source_nets`; if
> you manage the box from any other network, add its CIDR to
> `ssh_allowed_source_nets` in `group_vars/routers/vault.yml` or you will
> be cut off.

## Common workflows

```bash
# Apply only the firewall
ansible-playbook site.yml --tags firewall

# Rendered config without touching the box
ansible-playbook site.yml --check --diff

# Ad-hoc: check interfaces on the router
ansible routers -m command -a "ip -br addr"
```

## Web dashboard (RouterDash)

LAN-only HTTPS control panel (Mantine SPA + FastAPI, mandatory TOTP 2FA),
fully self-contained in `roles/dashboard/` — see its README for the full
architecture, API list and security model. Quick start:

```bash
# 1. Build the SPA on the control node (Node.js >= 20; once per frontend change)
roles/dashboard/app/build.sh

# 2. Deploy
ansible-playbook site.yml --tags dashboard

# 3. Create the admin (on the router; forces 2FA enrollment at first login)
ssh <router> "sudo -u routerdash sh -c 'cd /opt/routerdash/app && /opt/routerdash/venv/bin/python -m routerdash.manage create-admin <username>'"

# 4. Trust the LAN CA on your client (one time)
scp <router>:/etc/routerdash/certs/ca.crt /tmp/routerdash-ca.crt
sudo cp /tmp/routerdash-ca.crt /usr/local/share/ca-certificates/routerdash-ca.crt
sudo update-ca-certificates
```

Then browse to `https://router.bigblack.lan:8443/`. The port is LAN-only
(`firewall_lan_tcp_allowed` + bind to the LAN address); it is never
reachable from the WAN.

## DHCP lease management (on the router)

The `dhcp_dns` role deploys `/usr/local/sbin/dhcp-leases`, a small Python 3
tool for day-to-day lease administration. It must run as the unprivileged
`_kea` user — never as root (a root run rewrites the Kea config/lease files
as root-owned, and `kea-dhcp4-server` then crashes on its next start).
Prefix every command with `sudo -u _kea`. The router now uses
**Kea DHCPv4** (`kea-dhcp4-server`) instead of ISC dhcpd:

```bash
dhcp-leases --list                     # all active leases
dhcp-leases --list 192.168.1.0/24      # filter by subnet (CIDR)
dhcp-leases --list printer             # ...or by IP / MAC / hostname substring
dhcp-leases --list --all               # include declined/released/expired leases

dhcp-leases --expire 192.168.1.105     # delete a lease by IP (live, via
                                       #    the Kea control socket — no CSV
                                       #    rewrite, no restart)
dhcp-leases --expire aa:bb:cc:dd:ee:ff # ...or by MAC

dhcp-leases --reserve 192.168.1.50 aa:bb:cc:dd:ee:ff printer
dhcp-leases --show-reservations
dhcp-leases --unreserve printer
```

Notes:

- Reservations are written to `/etc/kea/kea-reservations.json` and merged
  into `/etc/kea/kea-dhcp4.conf` on every change — they survive
  `ansible-playbook` runs. For permanent, declarative hosts prefer
   `dhcp_static_hosts` in `group_vars/routers/main.yml`.
- Reservation changes validate the config with `kea-dhcp4 -t` and restart
  `kea-dhcp4-server` (via a restricted passwordless sudo rule for `_kea`
  in `/etc/sudoers.d/dhcp-leases`), then check it came back up. Use
  `--dry-run` to preview and `--no-restart` to defer the restart.
- `--expire` needs the running server: it sends `lease4-del` to the Kea
  control socket (`/run/kea/kea4-ctrl-socket`, directory owned `_kea`
  0750) so deletions are applied live without racing the lease CSV.
- On first run after migration, `dhcp-leases` auto-imports any host
  reservations from the old ISC `dhcpd.conf` / `dhcpd.reservations` and
  seeds active leases from `/var/lib/dhcp/dhcpd.leases` (seeding is
  skipped with a note if that file is not readable by `_kea`).

## Emergency WAN kill switch (`protective_shell`)

The `firewall` role deploys `/usr/local/sbin/protective_shell`, a Python 3
kill switch that **blocks all outbound traffic on the WAN interface** —
it cuts every open connection (router's own and forwarded LAN/VPN traffic)
and prevents new ones:

```bash
protective_shell status      # is the block active?
protective_shell on          # block everything outbound on the WAN
protective_shell off         # remove the block
protective_shell on -i eth0  # override the WAN interface
protective_shell on --keep-conntrack   # skip the conntrack flush
```

How it works:

- Creates a dedicated `inet protective_shell` nftables table with
  `forward`/`output` chains at priority **-300**, so its
  `oifname <WAN> counter drop` rules are evaluated *before* the main
  filter table (priority 0) — including before its
  `ct state established,related accept` rules.
- Flushes the conntrack table so existing sessions are torn down
  immediately instead of lingering until timeout.
- The WAN interface defaults to `wan_interface` from
   `group_vars/routers/main.yml` (written to `/etc/default/protective_shell`).
- The block is **runtime-only**: a reboot, or any `ansible-playbook` run
  (the managed `/etc/nftables.conf` starts with `flush ruleset`), clears
  it automatically. The `counter` on each drop rule lets you watch
  blocked packets via `protective_shell status`.

> **Warning:** if you enable it while connected over the WAN interface
> (e.g. WireGuard routed out the WAN, or SSH from the internet), you will
> be cut off — use a LAN or console session to run `protective_shell off`.

## Inbound WAN blocklist (`wan_block`)

The `firewall` role also deploys `/usr/local/sbin/wan_block`, a Python 3
tool that **blocks all inbound WAN traffic from a specific IP or subnet**
and tears down that source's existing sessions:

```bash
wan_block add 203.0.113.66                  # block a single IP
wan_block add 198.51.100.0/24 --note "scanners"
wan_block add 2001:db8::/32                 # IPv6 works too
wan_block remove 203.0.113.66               # unblock
wan_block list                              # entries + live rules/counters
wan_block apply                             # rebuild nftables from state file
wan_block clear --yes                       # remove all blocks
```

How it works:

- Entries are kept in `/etc/wan_blocklist.conf` (created once by Ansible,
  then managed only by the tool — playbook runs never clobber it).
- Every change atomically rebuilds a dedicated `inet wan_blocklist`
  nftables table: named sets (`flags interval`, so CIDRs match) plus
  `input`/`forward` chains at priority **-300** dropping
  `iifname <WAN>` traffic from a blocked source — evaluated *before* the
  main filter table, so even established sessions are cut.
- `add` also deletes the source's conntrack entries (`conntrack -D`),
  tearing down open sessions immediately (use `--keep-conntrack` to skip).
- Blocks are **persistent**: `wan_blocklist.service` (oneshot, after
  `nftables.service`) re-applies the list at every boot. The `counter`
  on each drop rule lets you see blocked packet counts in `wan_block list`.

## WAN port forwarding (`port_forward`)

The `firewall` role also deploys `/usr/local/sbin/port_forward`, a Python 3
tool for persistent inbound **port forwards (DNAT)** from the WAN to LAN
hosts — both TCP and UDP:

```bash
port_forward add 80 192.168.0.66 8080            # WAN :80 -> 192.168.0.66:8080
port_forward add 53 192.168.0.53                 # target port defaults to the forward port
port_forward add 8443 192.168.0.10 443 --note "home assistant"
port_forward delete 80                           # remove by forward port
port_forward list                                # entries + live rules/counters
port_forward apply                               # rebuild nftables from state file
```

How it works:

- Forwards are kept in `/etc/port_forward.conf` (created once by Ansible,
  then managed only by the tool — playbook runs never clobber it) and
  re-applied at every boot by `port_forward.service` (oneshot, after
  `nftables.service`), and after every playbook-triggered `nftables`
  restart (handler chain in the firewall role).
- Every change atomically rebuilds a dedicated `inet port_forward`
  nftables table (validated with `nft -c -f` before applying):
  - `prerouting` chain (priority -150, distinct from the managed nat
    table's -100): `iifname <WAN> tcp/udp dport N counter dnat to
    IP:PORT`, plus a NAT-reflection DNAT for LAN clients targeting any of
    the router's own addresses (`iifname <LAN> fib daddr type local ...`)
  - `forward` chain (priority -300): accepts DNAT'd traffic out the LAN
    interface (`oifname <LAN> ct status dnat`), which the drop-default
    main forward chain would otherwise discard (reply/established traffic
    rides the main table's `ct state established,related accept`)
  - `postrouting` chain (priority 110): masquerades DNAT'd traffic out
    the LAN interface, completing **NAT reflection** so LAN clients can
    reach the service via the router's WAN address too
- The forward port is the key — one forward per WAN port; `add` refuses
  to clobber an existing one (delete it first). Interfaces come from
  `/etc/default/port_forward` (`WAN_IF`/`LAN_IF`, overridable per
  invocation). The `counter` on each rule feeds `port_forward list`.

## WireGuard client onboarding




1. On your client: `wg genkey | tee client.key | wg pubkey > client.pub`
2. Add the peer to the vault — `ansible-vault edit group_vars/routers/vault.yml`
   (there is no per-peer `address` — `allowed_ips` is what routes to the peer):
   ```yaml
   wireguard_peers:
     - name: laptop
       public_key: "<client.pub contents>"
       allowed_ips: "10.44.0.2/32"
   ```
3. `ansible-playbook site.yml --tags wireguard`
4. Client config:
   ```ini
   [Interface]
   PrivateKey = <client.key contents>
   Address = 10.44.0.2/32
   DNS = 192.168.1.1

   [Peer]
   PublicKey = <server public key, printed on every Ansible run>
   Endpoint = <wan-ip-or-ddns>:51820
   AllowedIPs = 0.0.0.0/0        # route-all, or 192.168.1.0/24 for LAN-only
   PersistentKeepalive = 25
   ```

## Linting

```bash
pipx install ansible-lint
ansible-lint
```
