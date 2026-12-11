# Feature matrix

Which capabilities work on each backend, how sure we are of each, and what
stands between us and a Netgate-only integration.

- **Netgate API**: pfSense's built-in API, served by the Nexus controller
  (`pypfsense/netgate.py`, mapping in `netgate_map.py`).
- **REST API package** (pfrest): the community `pfSense-pkg-RESTAPI` v2
  (`pypfsense/pfrest.py`). It is end-of-life bound: it stops working when
  Netgate removes PHP from pfSense (see
  [pfrest discussion #962](https://github.com/pfrest/pfSense-pkg-RESTAPI/discussions/962)).

Accurate as of **v0.14.0** (domain `pfsense_rest`), tested against pfSense 26.07 / 26.07.1 on a
Netgate 6100 with pfrest v2.10.2.

**Goal:** the Netgate API matches or beats the REST API package on every row,
without the shell or PHP, so the pfrest backend can be dropped.

## Legend

| Mark | Meaning |
| --- | --- |
| ✅ | Supported and verified on real hardware. |
| 🟡 | Supported in code, but **not verified on hardware** (the test box lacks the feature, or the action wasn't run). Marked LIVE-CHECK in the code. |
| 🐚 | Works, but goes through the shell endpoint. Needs a user with shell access, and some rows also need PHP (see [Shell and PHP dependencies](#shell-and-php-dependencies)). |
| ⚠️ | Supported with a known defect or limitation, given in the notes. |
| ❌ | Not supported. The entity is unavailable or the action raises "unsupported". |

For REST API package actions, ✅ means the action has been in use with the
shipped integration. Only rule toggles and state deletes have a recorded
hardware test (see `CLAUDE.md`, "Findings from live hardware").

## Connection and setup

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| Auth: username + password | ✅ | ✅ | Netgate logs in to a 300 s JWT and refreshes it. pfrest uses HTTP Basic. |
| Auth: API key | ❌ | ✅ | Nexus has no API keys. |
| Auth: JWT | ✅ | ✅ | pfrest mints from `/api/v2/auth/jwt`. |
| Reauth and Reconfigure (switch backend in place) | ✅ | ✅ | Same device id required, so entities and history survive. |
| Login lockout protection | ✅ | n/a | A rejected login is never retried until the entry is rebuilt. |

## Sensors

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| WAN IP (+ DNS servers attribute) | ✅ | ✅ | |
| CPU usage % | ✅ | ✅ | Netgate: 60 s average. pfrest: instantaneous sample. |
| CPU count | ✅ | ✅ | |
| Memory usage % | ✅ | ✅ | Netgate reads about 3 points higher (`1 − fram/ram`). |
| Swap usage % | ✅ | ✅ | |
| mbuf usage % | ✅ | ⚠️ | pfrest returned `null` on the Netgate 6100. |
| Temperature | ✅ | ✅ | Netgate: hottest `cpu_N` sensor. |
| Load average 1 / 5 / 15 min | ✅ | ✅ | Netgate derives 5/15 from per-minute samples (within ~0.03 of `vm.loadavg`). |
| Uptime | ✅ | ✅ | |
| Disk usage % | ❌ | ✅ | **Parity gap.** No Nexus source found. |
| DHCP lease counts (total / online / idle) | ✅ | ✅ | |
| Per interface: status, bytes/packets passed + rates, errors, collisions | ✅ | ✅ | |
| Per interface: **blocked** bytes/packets | ❌ | ❌ | Nexus returns `in_bytes_block` etc. (mapped, no sensor yet). pfrest has no source. Opportunity to go beyond. |
| Per gateway: status, delay, stddev, loss | ✅ | ✅ | |
| Per OpenVPN server: clients, bytes in/out + rates | 🟡 | 🟡 | No OpenVPN servers on the test box. Shapes follow each API's spec. |
| Per CARP VIP: MASTER / BACKUP | 🟡 | 🟡 | No CARP VIPs on the test box. Status vocabulary unconfirmed. |
| State table: current / limit / used % | ✅ | ✅ 🐚 | pfrest greps `pfctl` through `command_prompt`. Netgate reads `/diag/pfinfo` (no shell). Netgate adds NAT states and source/destination IP counts. |
| NTP offset and stratum | ✅ | ❌ | |
| Dynamic DNS last update | ✅ 🐚 | ❌ | The API's `status`/`ip` are empty, so the IP and time come from cache files via the shell. Listed without shell, but with no value. |
| Certificate expiry | ✅ | ❌ | Private keys are never copied into state. |
| Boot environment | ✅ | ❌ | |
| DNS resolver upstream RTT | ✅ | ❌ | |
| pf table entry counts | ✅ | ❌ | |

## Binary sensors

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| CARP enabled (not in maintenance) | 🟡 | 🟡 | Read works on both. No CARP on the test box. |
| Pending notices (the web UI bell) | ✅ 🐚 | ✅ 🐚 | Neither API exposes notices. A PHP snippet runs through the shell, so **this dies with PHP on both backends**. |
| NTP synchronized | ✅ | ❌ | |
| Firewall schedule active | ✅ | ❌ | Evaluated in the firewall's timezone. |

## Switches

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| Firewall rule on/off | ✅ | ⚠️ | pfrest reports rules disabled in the web UI as **enabled** (pfrest bug), and needs a `statetype` backfill on write. Netgate reports them correctly. |
| NAT port-forward rule on/off | 🟡 | ✅ | No port forwards on the Netgate test box. The toggle body is from the spec. |
| NAT outbound rule on/off | 🟡 | ❌ | pfrest's `created_time` is null, so no switches. Netgate creates them, but the toggle is untested live. |
| Service start/stop | ✅ 🐚 | ✅ | Netgate runs `pfSsh.php playback svc` (**PHP**). OpenVPN instance args are LIVE-CHECK. Netgate also lists `coredns`. |

## Device tracking

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| Device tracker from ARP table | ✅ | ✅ | Netgate's `/diag/arp` takes ~5.6 s (reverse DNS, can't skip). |
| Delete ARP entry | ✅ | 🟡 | Netgate returns success even for an IP not in the table. pfrest: whether the endpoint takes an IP is unchecked, so the client looks up the numeric id first. |
| MAC vendor lookup | ✅ | ✅ | Local OUI lookup, backend-independent. |

## Updates

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| Firmware update available (installed vs latest) | ✅ | ❌ | pfrest has no base-system update source. |
| Firmware install | ✅ (opt-in) | ❌ | Off by default; turn on **Allow firmware install from Home Assistant**. Verified 26.07.1 → 26.07.2 on a Netgate 6100 (2026-12-01). |
| Safe firmware upgrade (snapshot, encrypted backup, remove/reinstall packages) | 🟡 | ❌ | Each step verified separately; the whole sequence only runs on a real upgrade. |
| "Back up first" (boot environment snapshot) | ✅ | ❌ | |
| Add-on package update entities + install | ✅ | ❌ | pfrest's `/system/packages` 500s. |

## Actions (services and buttons)

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| `update_alias` (add/remove address, apply) | ✅ | ✅ | Optionally kills the address's states afterwards (see `kill_states`). |
| `kill_states` | 🟡 | ✅ 🐚 | Netgate lists states and deletes each src/dst pair. The pair DELETE hasn't run against a real state yet. pfrest uses `pfctl -k`. |
| Kill states when a rule switch toggles | 🟡 | ✅ | pfrest uses the verified `__startswith` delete (octet-aligned IPv4 only). Netgate kills single hosts only. |
| `reset_state_table` / Reset State Table button | ✅ 🐚 | ✅ | Netgate runs `pfctl -F states` (shell, no PHP). |
| `set_default_gateway` | 🟡 | 🟡 | The test box has one gateway, so neither has switched it. Netgate assumes the gateway id is its list index. |
| `send_wol` | ✅ 🐚 | ✅ | Netgate runs `/usr/local/bin/wol` (shell, no PHP). |
| `system_reboot` / Reboot button | 🟡 | 🟡 | Not run on either. Netgate also supports the `fsck` mode; pfrest ignores it. |
| `system_halt` / Halt button | 🟡 | 🟡 | Not run on either. |
| `exec_command` | ✅ 🐚 | ✅ | pfrest cuts output at 1024 characters. |
| `ping`, `traceroute`, `test_port`, `dns_lookup` | ✅ | ❌ | Traceroute is UDP only. |
| `remove_table_entry` (pf table) | 🟡 | ❌ | Path verified; a successful deletion of a real entry is not. |

## Health and repairs

| Capability | Netgate API | REST API pkg | Notes |
| --- | --- | --- | --- |
| Health entities (status, connected, last poll, latency, run check) | ✅ | ✅ | |
| Per-check degradation (a failed read keeps its last value) | ✅ | ✅ | |
| Repair: unreachable / TLS / auth / API missing | ✅ | ✅ | After 3 consecutive failures. |
| Repair: privilege missing | ✅ | ✅ | |
| Repair: certificate expiring | ✅ | ❌ | |
| Repair: safe upgrade incomplete | 🟡 | ❌ | |
| Repair: move off pfrest (`pfrest_eol`) | n/a | ✅ | Raised when the Netgate controller is running. |
| Diagnostics download (redacted) | ✅ | ✅ | |

## Parity gaps: what blocks going Netgate-only

The Netgate API already does everything pfrest does except the rows below.
These are the work items for removing the pfrest backend.

1. **Disk usage sensor.** pfrest has it, Netgate doesn't. Look for a Nexus
   source (e.g. `/diag/activity`, monitoring datasets) or fall back to `df`
   through the shell.
2. **Unverified Netgate paths:** NAT port-forward and outbound toggles,
   `set_default_gateway`, reboot/halt, `kill_states` pair deletes and rule
   state kills. Each needs one approved test on hardware that has
   the feature.
3. **Unverified on both backends:** OpenVPN server sensors and service
   control, CARP status and VIP sensors. Need a box with OpenVPN and CARP.
4. **API key auth.** Nexus has none. Not fixable by us; username + password
   with a dedicated user covers it.

## Shell and PHP dependencies

The Netgate API has no endpoint for these, so they use `POST /diag/cmd/shell`.
That needs a user with shell access, and anything that calls PHP will break
when Netgate removes PHP, exactly like pfrest.

| Capability | Needs shell | Needs PHP | Spec lead |
| --- | --- | --- | --- |
| Service start/stop/restart | yes | **yes** (`pfSsh.php`) | Only per-package actions exist (`/ports/{frr,haproxy,siproxd}/service/action`). |
| Pending notices | yes | **yes** (`notices.inc`) | `/login` returns `alerts`; check whether those are pfSense notices. |
| Dynamic DNS last update | yes | no | |
| Wake-on-LAN | yes | no | |
| Reset state table | yes | no | Try an unfiltered `DELETE /diag/states` on a test box. |
| `exec_command` | yes | no | By design. |

Service control and notices are the two rows that would stop working on both
backends once PHP is gone. They are the highest-priority gaps.

## Beyond parity: unused Netgate API surface

Endpoints in Netgate's `pfapi_openapi.yml` that could become new features.
None are implemented yet.

- **WireGuard** status (`/vpn/wg/status`) and **IPsec** status / connect /
  disconnect (`/vpn/ipsec/status`, `/connect`, `/disconnect`).
- **OpenVPN** client kill (`/vpn/openvpn/killclient`) and client list.
- **CARP** maintenance mode switch and demotion reset
  (`/services/carp/maintenancemode`, `/resetdemotion`).
- **Captive portal** sessions and disconnect (`/services/capportal/...`).
- **ACME** certificate renew (`/services/acme/cert/{name}/renew`), which
  would pair with the certificate expiry repair.
- **AutoConfigBackup** trigger (`/services/acb/backup`).
- **Interface blocked-traffic counters** (already fetched, just needs
  sensors).
- Per-lease DHCP actions (`/services/dhcp/leases/{ip}`).

## Compared with other pfSense integrations

How this integration compares with the other pfSense integrations for Home
Assistant. Reviewed on 2026-12-10 from each project's code and README.

### The integrations

| Integration | Install | Talks to pfSense through | Latest release / last code change | Works once PHP is removed |
| --- | --- | --- | --- | --- |
| **This one** (`nolsen311/Pfsense-REST`, domain `pfsense_rest`) | HACS custom repo | Netgate API, or the REST API package | v0.14.0 on `main` (latest release v0.13.2, 2026-11-29) | Yes on the Netgate API, except the two PHP rows in [Shell and PHP dependencies](#shell-and-php-dependencies) |
| [travisghansen/hass-pfsense](https://github.com/travisghansen/hass-pfsense) | **HACS default list** | XML-RPC (built in to pfSense) | v0.6.7, last change 2025-12-17 (an HA 2025.12 fix) | No: XML-RPC is part of pfSense's PHP code |
| [DonTranQuiL/Pfsense-pro](https://github.com/DonTranQuiL/Pfsense-pro) (our upstream) | HACS custom repo / Marketplace | XML-RPC | v2.0.1b0, 2026-11-05 | No |
| [sdrapha/…-pfsense-gateways](https://github.com/sdrapha/home-assistant-custom-components-pfsense-gateways) | HACS default list | A PHP script you install on pfSense | 2023-06-09 | No |

Not compared:

- [slflowfoon/hass-pfsense](https://github.com/slflowfoon/hass-pfsense) is a
  small fork of travisghansen's that adds CA certificate expiry sensors.
- FauxAPI-based integrations (e.g. `JOHLC/pfSense-FauxAPI-ha`) are archived
  and deprecated.
- Home Assistant core has no pfSense integration. People also use the
  generic SNMP integration or MQTT scripts, which give sensors only.
- OPNsense integrations (`travisghansen/hass-opnsense`) are for a different
  firewall.

Both XML-RPC integrations need a user with the `System - HA node sync`
privilege, which is full control of the firewall. This one can run with a
narrower user (read-only groups, plus write groups only for what you
control).

### Capabilities

"Netgate" is this integration on the Netgate API. Cells for the other two are
what their code offers; we haven't run them.

| Capability | This (Netgate) | hass-pfsense | Pfsense-pro |
| --- | --- | --- | --- |
| System sensors: CPU %, memory %, temperature, load, uptime, WAN IP | ✅ | ✅ | ✅ |
| Disk / per-filesystem usage | ❌ | ✅ | ✅ |
| CPU frequency, boot time, mbuf counts, memory byte breakdown | ❌ | ✅ | ✅ |
| Interface traffic, errors and rates | ✅ | ✅ | ✅ |
| Interface **blocked** traffic counters | ❌ (data fetched, no sensor) | ✅ | ✅ |
| Gateway status, delay, loss | ✅ | ✅ | ✅ |
| OpenVPN server stats | 🟡 | ✅ | ✅ |
| CARP status and VIP sensors | 🟡 | ✅ | ✅ |
| DHCP lease counts | ✅ | ✅ | ✅ |
| State table usage | ✅ | ✅ | ✅ |
| pfBlockerNG block counts | ❌ | ❌ | ✅ |
| Pending notices sensor | ✅ 🐚 | ✅ | ✅ |
| File / close notice actions | ❌ | ✅ | ✅ |
| Firewall rule switches (shows GUI-disabled rules correctly) | ✅ | ✅ | ✅ |
| NAT port-forward and outbound switches | 🟡 | ✅ | ✅ |
| Service start/stop switches | ✅ 🐚 | ✅ | ✅ |
| Device tracker from ARP | ✅ | ✅ | ✅ |
| Firmware update entity | ✅ | ✅ | ✅ |
| Firmware install from HA | ✅ (opt-in) | ✅ | ✅ |
| Safe upgrade (snapshot, encrypted backup, package handling) | 🟡 | ❌ | ❌ |
| Add-on package updates | ✅ | ❌ | ❌ |
| Certificate expiry sensors + repair | ✅ | ❌ | ❌ |
| NTP, Dynamic DNS, boot environment, DNS resolver RTT | ✅ | ❌ | ❌ |
| Firewall schedule sensors | ✅ | ❌ | ❌ |
| pf table sensors + remove entry | ✅ | ❌ | ❌ |
| Ping, traceroute, port test, DNS lookup actions | ✅ | ❌ | ❌ |
| Alias add/remove action | ✅ | ❌ | ✅ |
| Kill states, reset state table, WOL, default gateway, reboot/halt | ✅ / 🟡 (see [Actions](#actions-services-and-buttons)) | ✅ | ✅ |
| Reboot / halt / reset-states buttons | ✅ | ❌ | ✅ |
| `exec_command` | ✅ 🐚 | ✅ | ✅ |
| `exec_php` | ❌ | ✅ | ✅ |
| Health entities, repairs, diagnostics download | ✅ | ❌ | ❌ |
| Change backend or credentials in place (Reconfigure) | ✅ | ❌ | ❌ |
| Lovelace dashboard card | ❌ | ❌ | ✅ |

### What this means

- **What we lack that they have:** disk usage, the extra system detail
  sensors (CPU frequency, boot time, mbuf and memory counts), interface
  blocked counters, pfBlockerNG counts, the notice actions, `exec_php` and a
  dashboard card. Blocked counters are the cheapest win, since the Netgate API
  already returns them. `exec_php` and the notice actions need PHP, so adding
  them would go against the Netgate-only goal.
- **Where we're ahead:** everything built on the Netgate API (packages,
  certificates, NTP, Dynamic DNS, boot environments, schedules, pf tables,
  diagnostics actions), the safe upgrade, health and repairs, a
  least-privilege user, and a transport that survives PHP removal.
- **Their outlook:** both XML-RPC integrations stop working when Netgate
  removes PHP. hass-pfsense is the one most users have (HACS default), and
  its only code change in the last 12 months was an HA 2025.12 fix.

## Keeping this current

Update this file in the same PR that adds a capability, verifies a 🟡 path on
hardware, or removes something. Detailed endpoint notes live in `CLAUDE.md`.
