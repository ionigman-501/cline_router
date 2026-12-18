# cline_router — Ansible-managed Debian router

Configuration management for a home router built on a **Lenovo ThinkCentre M920x**
(i5-9600T, 64GB RAM, 1TB SSD) with an **Intel X550-T2** dual-port 10GbE NIC,
running **Debian 13 (Trixie)**.

## What it configures

| Role | Purpose |
|---|---|
| `common` | Base packages, sysctls (IP forwarding, BBR, syncookies), unattended-upgrades, hardened `sshd_config` |
| `network` | `/etc/network/interfaces` — WAN (DHCP or static) + LAN on the X550 ports |
| `firewall` | `nftables` — stateful drop-by-default filter, NAT/masquerade, rate-limited SSH, drop logging |
| `dhcp_dns` | `bind9` + `isc-dhcp-server` — authoritative DNS for the LAN domain (forward + reverse zones) and DHCP with static leases |
| `wireguard` | Remote-access VPN on `wg0`, with auto-generated or supplied keys, and NAT for VPN clients |

## Layout

```
ansible.cfg            # project defaults
requirements.yml       # ansible-galaxy collections (ansible.posix, community.general)
inventory/hosts.yml    # the router host
group_vars/routers.yml # ALL tunables live here
site.yml               # main playbook
roles/                 # common, network, firewall, dhcp_dns, wireguard
```

## Control-node setup

Ansible doesn't run natively on Windows — use WSL2 (recommended), a Linux
control box, or Git-Bash-with-Python at a pinch:

```bash
# In WSL2 / Debian / Ubuntu
sudo apt install ansible
# or: pipx install ansible

# From the repo root:
ansible-galaxy collection install -r requirements.yml
```

## Target-node bootstrap

1. Install Debian 13 minimal (netinst, no desktop, SSH server enabled).
2. Note the X550 interface names: `ip link` (typically `enp2s0f0` / `enp2s0f1`).
3. Set `wan_interface` / `lan_interface` and the LAN IP scheme in
   `group_vars/routers.yml`.
4. Point `ansible_host` in `inventory/hosts.yml` at the machine.
5. First run:

```bash
ansible-playbook site.yml --check --diff   # dry run
ansible-playbook site.yml                  # apply
```

> **Warning:** the `network` role rewrites `/etc/network/interfaces` and the
> `firewall` role enables a drop-default firewall. If you manage the box over
> the interface being reconfigured, use a console/IPMI/physical session for the
> first apply, or run with `--tags common` first and review the rendered
> configs with `--check --diff`.

## Common workflows

```bash
# Apply only the firewall
ansible-playbook site.yml --tags firewall

# Rendered config without touching the box
ansible-playbook site.yml --check --diff

# Ad-hoc: check interfaces on the router
ansible routers -m command -a "ip -br addr"
```

## DHCP lease management (on the router)

The `dhcp_dns` role deploys `/usr/local/sbin/dhcp-leases`, a small Python 3
tool for day-to-day lease administration (run as root on the router):

```bash
dhcp-leases --list                     # all active leases
dhcp-leases --list 192.168.1.0/24      # filter by subnet (CIDR)
dhcp-leases --list printer             # ...or by IP / MAC / hostname substring
dhcp-leases --list --all               # include free/expired bindings

dhcp-leases --expire 192.168.1.105     # expire a lease by IP
dhcp-leases --expire aa:bb:cc:dd:ee:ff # ...or by MAC (backs up the lease file,
                                       #    restarts dhcpd)

dhcp-leases --reserve 192.168.1.50 aa:bb:cc:dd:ee:ff printer
dhcp-leases --show-reservations
dhcp-leases --unreserve printer
```

Notes:

- Reservations are written to `/etc/dhcp/dhcpd.reservations`, which is
  `include`d from the Ansible-managed `dhcpd.conf` — so they survive
  `ansible-playbook` runs. For permanent, declarative hosts prefer
  `dhcp_static_hosts` in `group_vars/routers.yml`.
- Every change validates the config with `dhcpd -t` and restarts
  `isc-dhcp-server`, then checks it came back up. Use `--dry-run` to preview
  and `--no-restart` to defer the restart.
- Expired lease files are backed up as `dhcpd.leases.bak-<timestamp>`.

## WireGuard client onboarding

1. On your client: `wg genkey | tee client.key | wg pubkey > client.pub`
2. Add to `group_vars/routers.yml`:
   ```yaml
   wireguard_peers:
     - name: laptop
       public_key: "<client.pub contents>"
       address: 10.44.0.2/32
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
   PublicKey = <server public key, printed by the first Ansible run>
   Endpoint = <wan-ip-or-ddns>:51820
   AllowedIPs = 0.0.0.0/0        # route-all, or 192.168.1.0/24 for LAN-only
   PersistentKeepalive = 25
   ```

## Linting

```bash
pipx install ansible-lint
ansible-lint
```
