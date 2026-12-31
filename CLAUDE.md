# pfSense-Pro — Netgate REST API v2 Migration

Working plan for migrating this Home Assistant integration off XML-RPC and onto the
pfSense REST API v2 (target: pfSense 26.07+).

Repo: https://github.com/nolsen311/Pfsense-REST (de-forked from DonTranQuiL/Pfsense-pro)

## Status of this document

Rewritten after connecting to a **live pfSense 26.07-RELEASE box running REST API
package v2.10.2**. Every "VERIFY" item from the first draft has been resolved
against the live OpenAPI schema (`/api/v2/schema/openapi`) and real responses.
Sample responses for every endpoint the integration touches were captured and
should become test fixtures (redact hostnames / IPs / serial / `netgate_id` /
MACs before committing).

A few things the test box does **not** exercise are marked **LIVE-CHECK** — resolve
them on hardware that has the feature before shipping that piece:

- OpenVPN server status shape (`switch.py` / telemetry openvpn) — no servers configured.
- CARP `carp_status` value vocabulary — no CARP virtual IPs configured.
- `GET /api/v2/system/packages` shape — no add-on packages installed (it 500s in
  that state, see Firmware section).
- Whether `DELETE /api/v2/diagnostics/arp_table/entry` accepts an IP string for `id`.

Resolved on hardware since the first draft — see "Findings from live hardware" below:
`DELETE /api/v2/firewall/states` source/dest filtering; the `disabled` field on
GUI-authored rules; `PATCH /firewall/rule` and empty `statetype`.

The integration has since been rewritten and shipped (all seven phases below are
done; see repo history through `v0.10.2`). This document is now two things: the
reference for pfRest behaviour, and — in "Project state & conventions" — how the
repo is built, tested and released.

## Findings from live hardware

Discovered running the shipped integration against the live Netgate 6100
(26.07-RELEASE, pfRest v2.10.2). These are pfRest behaviours, not integration
bugs, and matter to anyone touching the same endpoints.

### `disabled` is wrong for rules disabled in the pfSense web UI

`GET /api/v2/firewall/rules` (and the NAT list endpoints) return
`"disabled": false` for **every rule that was disabled through the pfSense
webConfigurator**, even though the GUI shows them disabled and pf is not loading
them. Confirmed against a rule whose `config.xml` literally contains
`<disabled></disabled>`.

Cause: pfRest models `disabled` as a `BooleanField` with the default
`indicates_true: ''`, and `BooleanField::_from_internal()` does a **strict**
`$internal_value === $this->indicates_true` comparison. pfSense's own GUI writes
the content-less element `<disabled></disabled>`, which pfSense's XML parser
loads as an empty array (not `''`), so `[] === ''` is false and pfRest reports
`false`. Rules disabled **through the REST API** store pfRest's own `''` token
and round-trip correctly.

Consequence: `is_on = not rule.get("disabled")` is correct code fed bad data —
GUI-disabled rules show as ON in Home Assistant. There is no clean client-side
fix; the API genuinely does not expose the real state for these rules. Report
upstream (https://github.com/pfrest/pfSense-pkg-RESTAPI) and/or check for a newer
package. `git blame` the `disabled` handling before assuming the integration is
at fault.

### `PATCH /firewall/rule` rejects a blank `statetype`

`PATCH /api/v2/firewall/rule {"id": N, "disabled": <bool>}` returns
`400 FIELD_EMPTY_NOT_ALLOWED: Field 'statetype' cannot be empty` for any rule
whose `statetype` is `""` in the config — again, the GUI writes
`<statetype></statetype>` for some rules (mostly `block`/`reject`). pfRest
re-validates the **whole** object on a PATCH, so an unrelated toggle fails.

Same root cause family: `statetype` is a `StringField(default: 'keep state',
choices: [...])` with no `allow_empty`, and `''` is present-but-invalid so the
default never applies.

Workaround shipped in the client (`_set_rule_disabled` /
`_RULE_REQUIRED_DEFAULTS`): when the rule's `statetype` is falsy, include
`"statetype": "keep state"` (pfSense's own default, a behavioural no-op) in the
PATCH body. Extend the table if other empty-but-required fields surface.

### `DELETE /api/v2/firewall/states` — the filter works

The earlier LIVE-CHECK is resolved. The **prefix** filter is reliable:

- `DELETE /api/v2/firewall/states?source__startswith=<prefix>` and
  `?destination__startswith=<prefix>` both delete the matching states.
  State endpoints render as `ip:port` (IPv4), so a host is `"192.0.2.10:"` and an
  octet-aligned network is its leading octets plus a dot (`"10.0.10."`).
- `limit=0` means "no limit" for both GET and DELETE — a single call deletes
  **every** matching state, no per-call cap. (`limit=100000` behaves
  pathologically; use `0`.)
- The DELETE response `data` is the list of deleted state objects, so `len(data)`
  is the deleted count.
- Not usable for non-octet-aligned CIDRs (e.g. `/25`) or IPv6 via `startswith`;
  the shipped `kill_states_for_rule` skips those rather than shelling out.
- Exact-match query params (`source=<ip>`) did **not** work with a bare IP; only
  the `__startswith` / `__contains` operators matched.

### Aside: HACS "no update available"

If a release goes unnoticed by HACS, check for a **version regression** — HACS
compares versions semantically and treats a lower `manifest.json` / tag as a
downgrade. This fork's manifest was briefly at `3.0.0` before the first `0.9.x`
tags existed; anyone whose HACS recorded `2.x`/`3.x` must remove and re-add the
integration. Keep the tag, `manifest.json`, and shipped content in lockstep
(see `.github/workflows/release.yml`, which now *verifies* tag == manifest
rather than rewriting the manifest after the tag).

## pfrest end of life & Netgate's official API

**This integration's transport has an expiry date.** Read this before planning
any significant feature work.

- **Announcement:** pfrest discussion #962 "Moving Forward" (2026-10-30),
  https://github.com/pfrest/pfSense-pkg-RESTAPI/discussions/962, following
  Netgate's "pfSense at 20" post (2026-10-29,
  https://www.netgate.com/blog/pfsense-at-20).
- **What Netgate announced:** pfSense CE and Plus reconverge into one edition
  starting with **26.10** ("before the end of November" 2026). Every install
  gets Netgate's built-in API (the Go-based Nexus controller, previously Plus
  only). The PHP GUI/codebase will be removed "with notice" once the new GUI
  covers everything. **No removal date.**
- **What it means for pfrest:** it is a PHP package, so it stops working the
  day PHP is removed. It is now in **maintenance mode** (bug/security fixes and
  compatibility releases only; it will keep supporting PHP-based releases that
  Netgate still supports). The maintainer says the official API "is not
  entirely 1:1" with pfrest — expect regressions on migration.
- **pfrest v2.11.0** (2026-11-01) is the first release carrying the EOL
  banner. Its fixes (HAProxy, ACME, Service `name` uniqueness, a
  `page-system-restapi-documentation` privilege) touch nothing this
  integration calls; v2.10.2 and v2.11.0 are interchangeable for us.
- **Official API spec:** https://github.com/Netgate/pfsense-api —
  `pfapi_openapi.yml` (OpenAPI, ~486 paths, title "pfSense API 1.0"; last
  synced to 26.03 + Snort-3 on 2026-05-25), rendered docs at
  https://netgate.github.io/pfsense-api, Python examples in the repo. No
  `servers` or `securitySchemes` in the spec; auth is session/JWT via
  `POST /login` (+ `/login/refresh`), not an `x-api-key`. Paths are
  unversioned and flat (`/system/status`, `/system/gateways/status`,
  `/services/dhcp/leases`, `/diag/arp`, `/diag/states`,
  `/firewall/rules/interface/...`, `/firewall/nat/port-forward`,
  `/firewall/nat/outbound`, `/services/carp/status`, `/services/status`,
  `/vpn/openvpn/status`, `/system/update`, `/diag/control`). Every surface in
  "Actually-consumed client surface" below has a plausible counterpart, but
  field shapes are unverified — **a port is a client-layer rewrite**, not a
  path swap. The `pypfsense` boundary plus the poll-state contract ("Consumer
  contracts" below) are what make that feasible without touching entities.
- **Tracking:** the migration plan lives in the GitHub issue labelled
  `upstream-watch`. `.github/workflows/upstream-watch.yml` runs weekly (and on
  `workflow_dispatch`) and comments on that issue when any of these change:
  pfrest latest release, #962 activity, pfrest's newest discussion,
  `Netgate/pfsense-api` head, the Netgate blog feed
  (`https://www.netgate.com/blog/rss.xml`), whether
  `docs.netgate.com/.../releases/26-10.html` exists, and the
  `DonTranQuiL/Pfsense-pro` head/release. Its state is a hidden
  `<!-- upstream-watch-state {...} -->` JSON marker in its last comment;
  deleting those comments resets it to a fresh baseline. A failing source
  keeps its old value and fails the run.

## Netgate API backend (`pypfsense/netgate.py`)

Verified against the live 26.07 box:

- **Login:** `POST /api/login {username, password}`, with both values
  **base64**. Returns `{token, user, version, alerts}` and sets
  `pfsense-refresh-token` (`Secure; HttpOnly; Path=/api/login/refresh`, 24 h).
- **Access token:** a JWT sent as Bearer. `exp` is **+300 s**; there is no
  `iat`. Claims: `addr, auth, exp, iss, keyid, username`.
- **Refresh:** `POST /api/login/refresh {username}` with Bearer + cookie
  returns a new 300 s token. The client refreshes 60 s before `exp`. If the
  refresh fails (bad bearer, cookie expired), it logs in again.
- **Errors:** `{errcode, errlevel, errmsg}`. An invalid or missing session is
  **HTTP 400** `"session invalid, reauthenticate (...)"`, not 401, so errors
  are typed from `errmsg` first. Bad credentials: 400 `"invalid credentials"`.
  A user without API groups: `"unauthorized login"`, mapped to privilege.
- **Lockout safety:** a rejected login is latched in the client (never
  retried), and concurrent reads wait on one login under `_auth_lock`. Only
  rebuilding the client (reauth/reload) tries again.
- **Refresh cookie:** handled by hand (`Cookie:` header). aiohttp's default
  jar drops cookies from bare-IP hosts.
- **Identity:**
  - `/system/status` → `status.ndi` (== pfrest `netgate_id`), `vndr` +
    `machine` → platform `"Netgate 6100"` (same as pfrest; falls back to
    `prod`), `osver` `"26.07-RELEASE - 20260807-1926"` → version/buildtime.
  - `/system/setup` → `hostname`, `domain`. `status.host` is the FQDN.
  - No serial (nothing reads it).
- **Reads (phase 2)** are mapped in `pypfsense/netgate_map.py`, which holds
  pure functions with unit tests. Verified on the live box against pfrest:
  every entity key matches (interfaces, gateways, services, all 59
  filter-rule switches, ARP MACs, WAN IP, DNS servers).
  - **Filter rules:** fetched per interface. Use the identities from
    `/system/interfaces/status` (the rules listing omits disabled interfaces),
    the groups from `interface_mappings`, plus `floating`. Drop `readonly` /
    tracker `NNNNN-NNNNN` system rules.
  - **Disabled flags:** Nexus reports them correctly. On the live box 14
    rules differ from pfrest, which is the pfrest bug.
  - **Telemetry:**
    - CPU = sum of user+nice+system+interrupt from
      `POST /system/monitoring {scope: system, dataset: processor}`. That's a
      60 s average (min resolution), so it differs from pfrest's
      instantaneous sample.
    - Temperature = hottest `cpu_N` from `sensors`, not `thermal_tz0` (a
      cooler board sensor).
    - **Shell fallback (empty monitoring datasets):** on one 26.07 box every
      `system` dataset (`processor`, `sensors`, `mbuf`, `states`) returned no
      samples for weeks, and restarting `pfnet-controller` didn't bring them
      back, so CPU and temperature went unavailable. When `processor` has no
      CPU series or `sensors` has no `cpu_N`, `get_telemetry` runs
      `_shell_cpu_temp`: `sysctl -n kern.cp_time` (cumulative ticks summed
      over all cores: user nice sys intr idle) and `sysctl dev.cpu | grep
      temperature` (`dev.cpu.N.temperature: 49.0C`). CPU is the tick delta
      against the previous poll's sample (kept in `_cp_time`), so it averages
      over the poll interval; the first call takes two samples with `sleep 1`.
      A counter that went backwards (reboot) gives no value for that poll.
      Parsers: `netgate_map.parse_cp_time` / `cpu_from_ticks` /
      `parse_cpu_temps`. It's read-only and needs the shell privilege; without
      it the values stay empty. When the datasets have data again they win and
      the shell isn't called. Verified live on 2026-12-29 against `top`.
    - mbuf = total/max from `mbuf`.
    - Memory = 1 − fram/ram from `/system/status`, about 3 points higher than
      pfrest.
    - The `memory` dataset returns zeros. `/mim/device/identity` `devinfo`
      usage figures are stale or zero, so don't use them.
    - **Load average** comes from `GET /controller/stats` `cpu_load`: the
      last 60 one-minute load values times 100, oldest first. The newest is
      the 1-minute value. 5 and 15 minutes are EWMAs of the samples, the
      kernel's decay, and come within ~0.03 of `sysctl vm.loadavg` on the
      box (a plain mean was further off). `storage` there is empty.
    - No source for disk usage (sensor unavailable).
  - **Gateways:** status `Online` → lower-cased. delay/loss are strings with
    units (`"14.995ms"`, `"0.0%"`) → parsed. No `srcip`/`substatus` (keys kept,
    so the attributes don't KeyError).
  - **Leases / ARP:** lease MACs are upper-case and get lower-cased. ARP has
    no hostname; `dnsresolve` stands in. `/diag/arp` takes ~5.6 s (reverse
    DNS, no option to skip), so the device-tracker poll takes ~6.5 s.
  - **New entities vs pfrest:** `coredns` service switch; NAT outbound
    switches (pfrest's `created_time` is null).
  - **Latency:** a full poll takes ~9 s (rules ~1.5 s per interface, NAT
    ~1.5 s each, `/system/status` ~2 s; the box partly serializes them).
    Keep the scan interval ≥ 30 s.
  - **Load on the controller (measured 2026-11-28, 26.07.1):** the poll is
    a large share of the controller's work. `pfnet-controller` averaged
    ~0.8 of a core over 10 days with the integration polling every 30 s,
    and ~0.3 with the integration disabled. Under that load single requests
    spiked to 17 s and polls and toggles timed out. Also on 26.07.1, the
    floor got slower whatever the load: `/system/status` ~3.7 s, each rules
    call ~2.5 s. Since then:
    - Filter and NAT rules are **cached for `RULES_TTL` (300 s)**: each
      per-interface rules response carries the whole alias, schedule and
      gateway catalogue, so the rules were most of a poll's cost. Any toggle
      clears the cache.
    - A **toggle reads one interface**: the full rules read records each
      tracker's interface, and the toggle re-reads only that one (it falls
      back to a fresh full read if the rule moved). Lookups run inside
      `_write_lock`, so simultaneous toggles run one after another.
    - Switches call `coordinator.async_request_refresh()` (debounced), not
      `async_refresh()`, so an automation toggling several rules triggers one
      or two polls, not one each.
    - The public read methods keep pfrest's signatures (`test_backend.py`
      enforces it); fresh reads go through private helpers.
    - **0.13.1 didn't lower the steady load** (still ~0.8 core). Timing every
      poll GET one by one showed why: **pf tables** cost the most. That's one
      request per table (30 on the live box). The tables are tiny (largest
      15 entries, 7 KB for all 30), but each request costs the controller
      1–2 s, and with the integration's own requests queued, up to 8 s. That's
      ~36 s of request time per poll, more than the rest of the poll together.
      So `get_pf_tables` is cached for `TABLES_TTL` (300 s), and removing an
      entry clears it.
    - Other costs measured, single requests: `/system/status` 3.7–10.5 s
      (read every poll); NAT lists ~533 KB each (full catalogue, now cached);
      rules ~228 KB per interface.
- **Writes (phase 4)**, verified on the live box on 2026-11-17 with the
  user's approval for each test:
  - **Rule toggles:** `POST /firewall/rules/interface/{if}/toggle/{id}
    {"value": true}` disables and `false` enables. The firewall reloads
    straight away and nothing is left dirty. `POST /system/config/dirty
    {"apply": true}` still runs after each write and is harmless when
    nothing is pending. NAT toggles use the same body (from the spec, not
    tested live).
  - **Aliases:** entries are `targets: [{name: <address>, descr}]`. The
    `address`/`detail` strings are always empty, and **are ignored on write**.
    `PUT /aliases` creates, `POST /aliases/{id}` updates (`id` = list index,
    a string), `DELETE /aliases/{id}` deletes. pf only loads an alias that a
    rule references, so `pfctl -t <alias> -T show` fails for an unused one.
  - **States:**
    - `DELETE /diag/states` rejects `srcip` without `dstip` (400 "dstip not
      specified").
    - `filter_str` is a substring match.
    - So `kill_states` lists the states with `GET /diag/states?filter_str=<ip>`
      (entries carry bare `src`/`dst` IPs), keeps the exact matches and
      deletes each `srcip`+`dstip` pair. That pair DELETE has not been run
      against a real state yet.
    - `reset_state_table` runs `pfctl -F states` through the shell, because
      it's unclear what an unfiltered DELETE does.
  - **Shell:** `POST /diag/cmd/shell {cmd: base64, timeout}`. The
    `response` is **base64** too, and errors come back in-band as text.
    Needs the shell privilege.
  - **Service control and WOL:** Nexus has no endpoint for either, so both go
    through the shell:
    - `pfSsh.php playback svc <action> <name>` (verified: restarting ntpd
      gave it a new PID);
    - `/usr/local/bin/wol -i <broadcast> <mac>` (the broadcast address is
      worked out from `/system/interfaces/status`).
  - **ARP:** `DELETE /diag/arp/{ip}` returns success for an IP that isn't
    in the table.
  - **Default gateway:** the `/system/gateways` GET returns `{defaults:
    {defaultgw4, defaultgw6}, gateways: [...]}` (no `id`), and the defaults
    are gateway `name`s. The PUT `/system/gateways/{index}` with `defaults`
    is from the spec. **LIVE-CHECK**: the box has one gateway, so the switch
    itself can't be tested.
  - **Reboot/halt:** `POST /diag/control {action: reboot|rebootfsck|halt}`,
    from the spec and not run. A dropped connection counts as success.
  - **Rule state kill:** Nexus rule `source`/`destination` are
    `{address, network, any, not, alias_id, port, label}`. Interface macros
    are in `network` and skipped; hosts and alias host targets are killed.
- **Firmware update entity:** `GET /system/update` gives
  `curr_base_system`/`latest_base_system` (`"26.07"`), `status_message`,
  `update_check_error`, `firmware_branch` and `boot_env`. These map to
  `firmware_update_info.base` (`installed_version`/`version`). The client
  caches the result for 1 h, and it reads about 1 s even with `refresh=true`.
  `/system/firmware` is the **board** firmware (coreboot), not pfSense.
  pfrest still returns `None`, so the entity is unavailable there.
- **Package updates** (Netgate only):
  - There is one update entity per add-on package (`package.<internal_name>`),
    from `GET /system/package/installed`.
  - Without `remote_check`, `update_available` and `available_version` are
    empty, but `version` already holds the latest version from pfSense's
    cached catalog. An update is therefore `version != installed_version`.
    `remote_check=true` takes ~15 s, too slow for the poll.
  - The list is cached for 1 h, and re-read every 60 s while an upgrade is
    pending.
  - Install: `POST /system/package/install {"packages": [{"name":
    "pfSense-pkg-<x>"}]}`. **Verified on 2026-11-17** (System_Patches
    2.3.5_1 → 2.3.6, approved by the user). The call returned in 0.5 s with
    `{transaction, progress: [{percent: 100, messages: ["__RC=0"], action:
    "install"}]}`, and `installed_version` changed within 20 s.
  - pfrest's `/system/packages` 500s even with packages installed, so pfrest
    raises `PfSenseUnsupportedError` (shown as an unsupported check, not a
    failure).
  - Don't use the Nexus package for testing: upgrading it restarts the API
    itself.
- **Certificates** (Netgate only):
  - `GET /system/certificates` (`certs`, ~2.2 s, cached for 1 h) returns
    every certificate **including its private key (`prv`)**, CSR and body.
    `netgate_map.certificates` copies only refid, name, type, `in_use`
    (pfSense's usage label, e.g. "DNS Resolver"), starts, expires, issuer and
    can_renew. Never add `prv`/`crt`/`csr` to the state, because diagnostics
    and attributes would carry them.
  - `ends` looks like `"2027-01-18 09:17:33 +0000 UTC"`.
  - Kept: certificates that are in use or of type server. Client/user certs
    (VPN users) are skipped. The live box has 35 certificates; 8 were kept,
    2 of them in use.
  - The `certificate_expiring` repair is a warning that counts **in-use
    certs only**, within `CERT_EXPIRY_WARNING_DAYS` (14) or already expired.
  - pfrest: unsupported.

- **State table** (both backends):
  - `get_state_table()` returns `{current, limit, used_percent}` from
    `pfctl -si` / `-sm` text (`util.parse_pf_states`; the State Table's
    "current entries", not Source Tracking's).
  - Netgate reads it from `GET /diag/pfinfo`, whose fields are
    **base64-encoded** text (~1.7 s, no shell needed). The `system/states`
    monitoring dataset adds `nat_states`, `source_ips` and
    `destination_ips`, which are 60 s averages. Its `pfstates` is an average
    too, so it isn't used for the count.
  - pfrest greps `pfctl` through `command_prompt` (~0.3 s). A missing
    privilege reports unsupported.
  - Verified live on both backends on 2026-11-17: ~1,950 states, a limit of
    805,000.
- **Pending notices** (both backends):
  - No API endpoint exposes pfSense's notices, the web UI's bell.
    `/controller/alarms` holds the Nexus controller's own alarms: 0, while
    pfSense had 27 notices. `/events` only carries config events.
  - `util.NOTICES_COMMAND` runs a PHP snippet with pfSense's `notices.inc`
    through each backend's `exec_command`. It returns `{count, latest}`, the
    newest 3 trimmed to 120 characters (618 characters for 27 notices, under
    pfrest's 1024 limit).
  - A missing shell privilege, a 404, or non-JSON output (no PHP) all become
    `PfSenseUnsupportedError`. The sensor then goes unavailable, and there's
    no privilege repair.
  - The sensor keeps the pre-v3 key `notices.pending_notices_present`.
  - Verified on both backends on 2026-11-17 (read-only).
- **Dynamic DNS** (Netgate only):
  - `GET /services/dyndns` (`dyndnses`) includes each entry's `username`,
    `password` (base64) and `updateurl`. `netgate_map.dyndns_entries` copies
    none of them.
  - The API's `status` and `ip` fields are **empty** on 26.07, even for an
    enabled, working entry.
  - The last update comes from pfSense's cache files instead, which hold
    `"<ip>|<unix time>"`. All entries are read in one shell call, cached for
    5 minutes.
  - File name, from `/etc/inc/dyndns.class`:
    `/conf/dyndns_<if><type>'<fqdn>'<id>.cache`, with the FQDN in quotes
    from `escapeshellarg`. The `*-v6` types write `<id>_v6.cache`.
  - The FQDN is `host.domainname` for providers with a domain (Cloudflare:
    `@.example.com`), or just `host`.
  - Cache files of deleted entries stay behind (the live box has a
    `cloudflare-v6 … 1_v6.cache` with no entry 1), so match by name and
    never glob.
  - Without shell access, entries are still listed with
    `cache_readable: false` and no IP.
  - pfrest: unsupported.
  - Verified live (read-only) on 2026-11-17: one Cloudflare entry, IPv4 from
    2026-10-26.
- **NTP** (Netgate only):
  - `GET /services/ntp/status` gives `{enabled, query_enabled, servers}`.
    Each server is ntpq's peer line **as strings** (`offset "+3.704"` in ms,
    `stratum "2"`), with pfSense's tally label in `status`.
  - "Active Peer" or "PPS Peer" means selected. The others are
    Candidate/Outlier/False Ticker/Excess/Backup/Unreach.
  - The `.POOL.` placeholder row (stratum 16) is dropped.
  - `netgate_map.ntp_status` returns synchronized, the selected peer, and
    offset/stratum (`None` when nothing is selected).
  - pfrest: unsupported, so the sync sensor is unavailable.
  - Verified live (read-only) on 2026-11-17: stratum 2, +3.704 ms.
- **Boot environments** (Netgate only):
  - `GET /system/bootenv` returns `{envs: {<name>: {...}}}`. `creation` is a
    unix time string (`creation_nice` is the box's local time), `used` is
    bytes as a string, and `descr` is `"-"` when unset. Cached for 5 min.
  - `POST /system/bootenv/quick {}` **verified 2026-11-17** (approved):
    returned `{"name": "quick-20261117165509"}` in 6 s, a 24 KB clone of the
    running 26.07, and didn't change active/next boot.
    `DELETE /system/bootenv/{name}` returned `{"result": "deleted
    success"}`. The test environment was deleted, so the box is as before.
  - Firmware and package update entities declare `BACKUP`. `backup: true`
    snapshots first, and if the snapshot fails the install is aborted
    (`_snapshot_before_install`).
  - pfrest: unsupported.
- **Safe firmware upgrade** (`safe_upgrade.py`, Netgate only; options
  `firmware_safe_upgrade`, `firmware_backup_password` (redacted in
  diagnostics) and `firmware_keep_packages`):
  - Install runs `SafeUpgrade.async_start` in an entry background task:
    snapshot → `POST /diag/backup {area:"", norrd, enc, pwd}` → remove
    packages → `start_firmware_update` → (coordinator sees the new
    `installed_version`) → reinstall.
  - The plan is in `Store` `pfsense_rest.safe_upgrade.<entry_id>` and saved after
    every step. On load, a plan cut off before the upgrade counts as failed,
    and `reinstalling` resumes.
  - **`Nexus` is always kept**: removing it kills the API mid-sequence.
    `ALWAYS_KEEP_PACKAGES`.
  - Failure before the upgrade: reinstall the removed packages, don't upgrade,
    and raise a repair (`packages_back`, so a retry is allowed). Failure or a
    2 h timeout after the upgrade started: leave the packages removed (the
    user's choice) and raise `safe_upgrade_incomplete`. That clears itself
    when the poll's package list contains them all again.
  - Verified pieces (2026-11-17, approved):
    - The encrypted backup: 903 KB in 1.3 s, starting `---- BEGIN
      config.xml ----`, with no plaintext.
    - Install then remove of `pfSense-pkg-nut`: listed 31 s after install,
      gone 9 s after `DELETE /system/package/name/pfSense-pkg-nut` (full
      name).
    - The whole sequence runs only on a real upgrade and is still
      unverified: the 2026-12-01 firmware test was a plain install (no
      snapshot, no config backup). Nate will test it himself. `_http(raw=True)` returns bytes
      for 2xx responses.
- **DNS resolver** (Netgate only):
  - `GET /services/dnsresolver/status` returns `{speed, stats}`, from
    Unbound's infra cache, with one row per upstream, `server`
    `"1.1.1.1@853"`.
  - `speed` has `rtt` (the smoothed RTT), `ping`, `var`, `rto` (ms ints) and
    `timeout_a/aaaa/other`. `stats` has the `lame_*` flags. They're merged
    by server in `netgate_map.dns_resolver_status`.
  - It's polled every time: one RTT sensor per upstream, created at setup.
  - pfrest: unsupported.
- **Firewall schedules** (Netgate only):
  - `GET /firewall/schedules` returns `{schedules: [{id, name, descr,
    timerange: [{position, month, day, hour, rangedescr}], schedlabel}]}`.
  - `position` holds ISO weekdays ("1,2,…,7", 1 = Monday). `month`/`day`
    are parallel lists for date ranges. `hour` is `"HH:MM-HH:MM"`.
  - Overnight ranges are split by pfSense into `22:00-23:59` and
    `00:00-06:00`, so the end minute is **inclusive**.
  - There's no "active now" field. `schedule_active()` evaluates it in the
    firewall's timezone (`/system/setup` `timezone`, e.g.
    `America/Los_Angeles`), not HA's.
  - Cached for 5 min; one binary sensor per schedule.
  - pfrest: unsupported.
  - Verified live (read-only) on 2026-11-17: 2 upstreams (DoT); 2 schedules.
- **pf tables** (Netgate only):
  - `GET /diag/tables` lists `{tables: [{table_name, avail_action,
    action_descr}]}` with no counts, so each table is read from
    `GET /diag/tables/{name}` (`{table_name, last_update, avail_action,
    entries: [str]}`): 30 tables in 0.9 s with at most 4 in flight.
  - `bogons` has ~3,000 entries, so `netgate_map.pf_table` keeps the count
    plus the first 50 (`truncated`), and the sensor's `entries` attribute
    is unrecorded.
  - Sensors are enabled by default only for `PF_TABLES_ENABLED` (sshguard,
    virusprot, snort2c, bogons). Alias tables start disabled.
  - `remove_table_entry` (`SupportsResponse.OPTIONAL`, since it writes):
    `DELETE /diag/tables/{table}/{entry}`, with the entry URL-encoded. It
    changes runtime pf only, so a filter reload restores an alias table.
    Verified on 2026-11-18 (approved):
    - a missing entry in the empty `sshguard` table returns success and the
      table;
    - `bogons` returns 400 `"bogons table does not support invididual entry
      deletion"`, which shows the encoded path reached the table.
    - A successful deletion of a real entry is still unverified, because no
      runtime table had one.
  - pfrest: unsupported.
- **Diagnostics actions** (Netgate only; `pypfsense/diag.py` parsers;
  `ServiceRegistrar._register_diagnostics`, `SupportsResponse.ONLY`):
  - They're **not** routed through entities like the other services. They
    take an optional `config_entry_id`, required with more than one
    firewall.
  - `POST /diag/ping {host, count ≤20, ipv6, source_addr}` returns ping's
    text in `results`.
  - `POST /diag/traceroute` **needs `proto` ("ipv4"/"ipv6")**, otherwise 400
    "invalid protocol ()". It returns the text in `results`. A hop's extra
    routers are continuation lines. `icmp: true` got no replies (90 s), so
    it's UDP only.
  - `POST /diag/testport {host, port, ip_proto}`: open → `{response:
    "Connection to … succeeded!"}`. Closed → **HTTP 400** `connection to
    h:p failed (...)` after ~10 s, mapped to `open: false`.
  - `GET /diag/dns?host=` gives `{results: [{type, data}], timings:
    [{server, time: "7 msec"}]}`.
  - Verified live on 2026-11-17. They change nothing on the box.
- **Firmware install (opt-in by design):**
  - **Verified on 2026-12-01:** the Netgate 6100 upgraded 26.07.1 →
    26.07.2 through HA's install action (plain install; safe upgrade and
    "Back up first" were off).
  - Netgate entries get an Install button only when the option
    `firmware_install_unverified` (`CONF_FIRMWARE_INSTALL_UNVERIFIED`,
    default off) is on. It stays opt-in on purpose so nobody upgrades a
    firewall by accident. The key keeps its old name because renaming it
    would drop existing users' setting. While it's on, `release_summary`
    says the firewall reboots during the upgrade.
  - `start_firmware_update()` sends `POST /system/update {"firmware_branch":
    <current branch>}`. A dropped connection counts as started. The client then re-reads `/system/update` every 60 s instead
    of hourly, until the installed version changes.
  - The entity declares `INSTALL | PROGRESS` and stays `in_progress` until
    the installed version changes, or for at most 2 h. Without `PROGRESS`, HA
    ignores the entity's `in_progress` and shows "installing" only while
    `async_install` runs.
  - pfrest raises `PfSenseUnsupportedError`. `/system/update/progress`
    (`messages`, `completed`, timestamps) is unused because `completed`'s
    meaning is unknown: it reads 0 after a finished check.
- **Reconfigure** (`async_step_reconfigure`, a menu of
  `reconfigure_<auth method>` steps):
  - It switches an entry between backends, auth methods, URLs or
    credentials in place.
  - The device id must match (`wrong_device` otherwise), so entity unique ids
    and history survive.
  - The entry data is **replaced**, so the old method's secrets are dropped.
  - When switching to Netgate, the form keeps the host and pre-fills port
    8443. It never pre-fills secrets.
  - The `pfrest_eol` repair points users here, and it clears itself after
    the reload (it is only raised for pfrest entries).
- The config flow's catch-all `except Exception` used to swallow HA's
  `AbortFlow`, so adding a firewall twice showed "unknown error" instead of
  `already_configured`. `AbortFlow` is now re-raised.
- `_get_shared()` dedupes concurrent GETs of one path for 5 s.
  `/system/status` feeds several methods.
- Config flow: menu option `netgate` (`auth_method: netgate`,
  `backend: netgate`). Config entry **VERSION 5**; v4→v5 stamps
  `backend: pfrest`.

## Health checks (issue #14)

- `health.py` holds a per-entry `HealthTracker` (`hass.data[DOMAIN][entry_id][HEALTH]`).
  `PfSenseData.update()` runs the reads in `_POLL_READS` with
  `gather(return_exceptions=True)`. A failed read keeps its previous value (or
  an empty default) and is recorded as a failed *check*. Only auth errors and
  failures of the core identity reads (`_CORE_KEYS`) fail the whole poll.
- **403 no longer starts reauth.** `PfSensePrivilegeError` degrades the
  affected check and raises a `privilege_missing` repair. Only
  `PfSenseAuthError` raises `ConfigEntryAuthFailed`.
- On a failed poll, the on-disk cache is served only while it is younger than
  `stale_after` (max(600 s, 5 × scan interval)). At startup any cache is
  served, so the entry still loads. Past that limit the poll raises `UpdateFailed`.
- `telemetry_update_time` in the poll state records when telemetry was really
  fetched, so rate math stays correct when telemetry was reused.
- Health entities subscribe to the tracker (`async_add_listener`), not just the
  coordinator, because HA skips listener updates for back-to-back failed
  refreshes.
- `PfSenseUnsupportedError` → check kind `unsupported`. It is shown per check
  but is not a failure (status stays `ok`).
- Poll-level repairs need `FAILURES_BEFORE_ISSUE` (3) consecutive failures.
  `pfrest_eol` fires when a pfrest entry sees the `pfnet-controller` service
  running (verified on the live box). Error kinds come from `classify()`; the
  Netgate backend must raise the same `PfSense*Error` types.
- `diagnostics.py` redacts credentials/URL and scrubs IPs, MACs and URLs from
  error text.
- The `Error unloading entry` / `KeyError: 'pfsense'` noise in
  `test_config_flow.py` output predates this. Those tests create entries
  without patching setup.

## Upstream (DonTranQuiL/Pfsense-pro) sync log

Upstream is still XML-RPC, so its code changes rarely port. Last reviewed at
upstream `17c399c` (2026-11-05); fork point was `89ccddc` (2026-06-17).

- **Taken:** `manifest.json` `categories` (HA 2026.11 Marketplace), the
  Marketplace install section of the README, the GitHub Actions major bumps
  (checkout/setup-python v7, cache v6, stale v11) and the stale bot's
  `exempt-pr-labels: dependencies`.
- **Not applicable:** the null-`get_config()` guard (upstream #9) — a failed
  read keeps its previous value or an empty default (see "Health checks"), so
  `services` / rule lists are never `None`; upstream's `ruff.toml` ignore list (we run the full HA rule set);
  the `ai_engineer/` workflows (removed here, later removed upstream too).
- **Skipped by choice:** Discord release announcements, Liberapay
  `FUNDING.yml`, the `www/pfsense-command-center.js` Lovelace card (it reads
  upstream's entity set; would need checking against our pruned sensors).
- PR numbers #1–#8 in this repo's history are upstream's (they predate the
  de-fork); their merge commits are not on our `main`. With the `upstream`
  remote added locally, run `gh repo set-default nolsen311/Pfsense-REST` or
  `gh` may target upstream, and don't push upstream's `v2.x` tags.

## Project state & conventions

Everything below the migration plan is done and released. This section is the
current state of the repo — read it before touching tooling, tests or a release.

`docs/feature-matrix.md` is the per-backend capability matrix (linked from
the README). Update it in the same PR that adds a capability, verifies a
LIVE-CHECK path, or removes something.

### Identity

- Repo: `nolsen311/Pfsense-REST` (was `Pfsense-REST` created from, then
  **de-forked** from, `DonTranQuiL/Pfsense-pro` so PRs don't land upstream).
  HACS name is "pfSense REST"; integration `domain` is **`pfsense_rest`**
  (folder `custom_components/pfsense_rest`, actions `pfsense_rest.*`).
- The domain was `pfsense` until v0.14.0 (#41). It was renamed because
  `travisghansen/hass-pfsense` holds `pfsense` in the HACS default catalog, and
  two repos installing into one folder breaks the Marketplace. The rename is
  breaking: existing installs remove and re-add the integration once, and
  history doesn't carry over (README "Upgrading from 0.13").
- The icon ships in-repo at `custom_components/pfsense_rest/brand/`
  (`icon.png`, `icon@2x.png`; supported since HA 2026.3, which is why
  `hacs.json` requires 2026.3.0). We no longer borrow the `pfsense` brand from
  `home-assistant/brands`.
- Older notes below that say `pfsense.<action>` (e.g. "Confirmed breaking
  changes") describe the pre-0.14 domain.

### Authentication

Ported from the unmerged `claude-md-auth` branch (2026-09, `v0.10.2`) and
updated to the current code.

The entry records its backend in `backend` and its method in `auth_method`.
The Netgate API (`auth_method: netgate`) logs in with a username and password;
see "Netgate API backend" above. The REST API package has three methods,
which are mutually exclusive on the box:

- **`PfRestClient(url, session, *, auth_method, api_key | username/password,
  verify_ssl)`** in `pypfsense/pfrest.py`:
  - `api_key` sends the `x-api-key` header.
  - `basic` sends `Authorization: Basic`, built by hand (not the deprecated
    `aiohttp.BasicAuth`).
  - `jwt` sends a Bearer token minted from `POST /api/v2/auth/jwt`
    (authenticated with Basic; the response is `{"data": {"token": ...}}`,
    and the TTL is `RESTAPISettings.jwt_exp`, 3600 s by default). The token
    is cached. On a `401` it's cleared and re-minted, and the call is retried
    once (`_retried` guard). Minting itself never retries.
- **`client_from_config(url, session, data, verify_ssl)`** in
  `pypfsense/__init__.py` builds the right client from config-entry data
  (`backend`, then `auth_method`). Both `async_setup_entry` and
  `config_flow.py` use it, and it's the patch target in tests
  (`custom_components.pfsense_rest.client_from_config` /
  `...config_flow.client_from_config`).
- **The box must have the method enabled** at System › REST API › Settings
  (`auth_methods`, default `["BasicAuth"]`). The `invalid_auth` string says so.
- **Config entry VERSION 5.** The migration chain:
  - v1→v2 folds `tls_insecure` into `verify_ssl`.
  - v2→v3 strips the XML-RPC username and password and forces reauth. The
    stored password is *not* revived as Basic auth.
  - v3→v4 stamps `auth_method: api_key`.
  - v4→v5 stamps `backend: pfrest`.
  - The unique id stays `slugify(<netgate_id>)` throughout.
- `reauth_confirm` asks again for whatever the entry's method needs.
  Reconfigure can switch method or backend (see "Netgate API backend").

### Lint / format

- `pyproject.toml` `[tool.ruff]` is the **Home Assistant core selection,
  verbatim** (kept in sync manually with `home-assistant/core`'s `pyproject.toml`).
  There is **no** project-specific ignore block — the whole codebase passes
  `ruff check .` and `ruff format --check .` against the full HA rule set.
  `required-version = ">=0.16.5"`.
- Two per-file-ignores beyond HA's: `tests/**` also ignores `SLF001` (tests poke
  internals) and relative imports are allowed under `custom_components/*/*`.
- A handful of `# noqa` with reasons remain in-tree (`C901` on the two
  entity-builder callbacks in `sensor.py`; `PLC0415` on the deferred
  `services.py` import that breaks a cycle; `BLE001` is not actually raised by
  modern ruff on the log-and-continue handlers).
- `.github/workflows/codechecker.yml` pins **`ruff==0.16.6`** and runs
  `ruff check --fix . && ruff format .`, then `git-auto-commit`s the result
  onto the branch (`ref: ${{ github.head_ref || github.ref_name }}` so it's not
  a detached checkout). Bump the pin and the `pyproject.toml` rules together.

### Tests

- `tests/` is a package (`tests/__init__.py`). Run:
  `pytest -v tests/ --cov=custom_components/pfsense_rest/`.
- Uses `aioresponses` (not `respx`) for the client unit tests and
  `pytest-homeassistant-custom-component` for the entity/setup tests.
- HA-version gotchas that were hit and fixed — keep them in mind:
  - `DataUpdateCoordinator(...)` **must** be passed `config_entry=entry`, and
    `async_config_entry_first_refresh()` is only valid while the entry is in
    `SETUP_IN_PROGRESS`. Setup tests must go through
    `hass.config_entries.async_setup(entry.entry_id)`, not call
    `async_setup_entry(hass, entry)` directly.
- CI workflow is `.github/workflows/hass-ci.yml` (Python 3.13, `pull_request` +
  `push` to `main`, path-filtered to `custom_components/**` and `tests/**`).

### Release process

1. Bump `custom_components/pfsense_rest/manifest.json` `version` in a normal commit
   on the feature branch. **Never let the tag out-run the manifest** — that was
   the 0.9.x tag/manifest-lag bug.
2. Merge to `main` (a merge commit or rebase, so per-commit history survives).
3. Create a GitHub Release: tag `v<version>` on `main`, publish (not draft, not
   pre-release). `.github/workflows/release.yml` (trigger: `release: published`)
   **verifies `v<version>` == `manifest.json` version** and fails loudly on a
   mismatch, then builds and attaches `pfsense_rest.zip` (named after the
   integration folder). It no longer edits the
   manifest.
4. `.github/workflows/release-drafter.yml` drafts notes from PR labels
   (config: `.github/release-drafter.yml`); its suggested version is a plain
   patch bump off the last tag — override the tag when it's wrong.
- A pre-release must use a plain `vX.Y.Z` tag: a `-rc` or `-beta` suffix
  fails release.yml's tag == manifest check. `release: published` fires for
  pre-releases too, and HACS offers them only to users with "Show beta
  versions" on.
- Version must only ever increase (HACS treats a lower manifest/tag as a
  downgrade and shows no update — see the HACS aside above).
- Released so far: `v0.9.0`, `v0.9.1`, `v0.9.3` (skipped `v0.9.2`), `v0.10.0`,
  `v0.10.1` (marked Latest), `v0.10.2` (auth methods — published as a
  **pre-release**, so HACS users on default settings are not offered it;
  `release.yml` preserves the prerelease/draft flag, so promote it in the
  GitHub UI when ready).
  `v0.11.0` is the Netgate API backend: Reconfigure, firmware info and an
  opt-in install. It was published as **Latest**, skipping a pre-release
  because the repo has no known users yet.
  It has **no `pfsense.zip`** (the asset's name before the rename): the repo's *immutable releases* setting was
  on, so release.yml couldn't attach the asset after publishing. The setting
  is now off. HACS installs from the tag, so nothing needs the zip.
  `v0.12.0` (Latest) adds the Tier 1 features from roadmap #21: package
  updates, pending notices, state table, certificate expiry, Dynamic DNS and
  NTP.
  `v0.13.0` (Latest) adds the Tier 2 features: boot environments and "Back
  up first", the opt-in safe firmware upgrade, the diagnostics actions, DNS
  resolver RTT and schedule sensors, and pf tables (#29–#33).
  `v0.14.0` (manifest bumped in #41, not yet released) renames the domain to
  `pfsense_rest` for the HACS default store; see "Identity".

## Target environment (confirmed)

| Fact | Value |
| --- | --- |
| pfSense | `26.07-RELEASE` (base `26.07`, patch `0`) |
| REST API package | community **pfSense-pkg-RESTAPI v2.10.2** (`pfrest`; Netgate ships it, it is not a separate fork). v2.11.0 (2026-11-01) is compatible; the package is now end-of-life-bound — see "pfrest end of life" above. |
| API base path | `/api/v2/` |
| API port | **non-standard** on this box (`8444`); the GUI/HAProxy is on `443`, and `8443` is an unrelated API. The config flow must take a full base URL including port. |
| Auth header | `x-api-key: <key>` (schema also offers `BasicAuth` and `JWTAuth`; we use the key) |
| Schema URL | `https://<host>:<port>/api/v2/schema/openapi` (JSON; **not** `openapi.json`). Swagger UI at `/api/v2/documentation`. |
| Success envelope | `{"code":200,"status":"ok","response_id":"SUCCESS","message":"","data":{...},"_links":{}}` |
| Error envelope | same shape, non-2xx `code`, human `message`, machine `response_id` (e.g. `AUTH_AUTHENTICATION_FAILED`, `MODEL_REQUIRES_ID`, `MODELSET_FIRST_REQUESTED_WITH_NO_MODEL_OBJECTS`) |
| Bad/missing key | HTTP `401` + `response_id: AUTH_AUTHENTICATION_FAILED` |
| GraphQL | `POST /api/v2/graphql` present |
| Apply model | writes are staged; **`?apply=true` exists only on `DELETE`** for firewall/routing resources — `POST`/`PATCH` have no apply param and no `apply` body field, so a separate `POST /api/v2/{firewall,routing}/apply` call is required |

## Decisions already made (don't re-litigate)

1. **Full replacement, REST v2 only.** No XML-RPC fallback; installs without the
   REST API package (or below its minimum) are out of scope for this fork.
2. **Auth: API key via `x-api-key` by default** — superseded in part by
   `v0.10.2` (PR #10): the config flow is now a menu offering API key,
   username+password (`Authorization: Basic`), or JWT (Bearer minted from
   `POST /api/v2/auth/jwt`, cached, re-minted once on 401). The entry records
   `auth_method`; config-entry `VERSION` is 4.
3. **Native async.** `aiohttp` via
   `homeassistant.helpers.aiohttp_client.async_get_clientsession(hass)`. Rationale:
   the repo already leans this way (`respx` is in `requirements*.txt`), it is the
   HA norm, it removes the `async_add_executor_job` indirection in `__init__.py` /
   `config_flow.py`, removes the `_apply_timeout` global-socket-timeout hack, and
   lets the poll fan out with `asyncio.gather`. `pypfsense` client methods become
   coroutines. Swap `respx` → `aioresponses` in the test requirements.
4. **Config-entry schema bumps to v3** with a reauth flow (an API key cannot be
   derived from a stored password).

## Connection / auth layer

- Base URL: user-entered, e.g. `https://pfsense.example:8444`. Keep scheme + netloc
  (+ port), append `/api/v2`.
- Send `x-api-key: <key>` on every request. Respect a `verify_ssl` option
  (`ClientSession` with an ssl context, or `ssl=False`).
- Parse the envelope; treat non-2xx `code` as an error carrying `response_id` +
  `message`.
- Config-flow error mapping:
  - `401` / `AUTH_AUTHENTICATION_FAILED` → `invalid_auth`
  - `403` → `privilege_missing`
  - DNS failure / connection refused → `cannot_connect`
  - TLS cert verification failure → `cannot_connect_ssl`
  - `404` on `GET /api/v2/system/version` → dedicated "REST API package not
    installed, or wrong port" error
- Validation probe for "add integration": `GET /api/v2/status/system` — returns the
  full device identity in one call.
- Use `aiohttp.ClientTimeout`; the reboot/halt calls will drop the connection —
  catch the timeout/`ClientError` and treat it as success, not failure.
- No XML-RPC mutex exists anymore. Reads may run concurrently; **write→apply pairs
  must be serialized behind an `asyncio.Lock`** (concurrent `/apply` calls race).

## Consumer contracts that must not break (or must be migrated)

The risky part of this rewrite is not the HTTP calls — it is four shapes that
other files are hard-coded to. Preserve them, or migrate deliberately.

1. **Poll-state dict** built by `PfSenseData.update()` in
   [custom_components/pfsense_rest/__init__.py](custom_components/pfsense_rest/__init__.py).
   Entities read `system_info`, `host_firmware_version`, `telemetry`, `config`,
   `services`, `carp_interfaces`, `carp_status`, `dhcp_leases`, `dhcp_stats`,
   `notices`, `arp_table`, `firmware_update_info`, `update_time`, `previous_state`
   directly. Keep the keys; change how they are filled. (`notices` is being
   removed — see below.)

2. **`state["config"]`** is read in only two places:
   [switch.py](custom_components/pfsense_rest/switch.py) (`config.filter.rule`,
   `config.nat.rule`, `config.nat.outbound.rule` — used to *construct* the rule
   switch entities and read `tracker` / `created.time` / `descr` /
   `associated-rule-id` / `disabled`) and
   [sensor.py:398](custom_components/pfsense_rest/sensor.py#L398)
   (`config.system.dnsserver`). There is no raw-config endpoint by design.
   Replace with discrete fetches; `switch.py` entity construction is a rewrite,
   not a re-plumb.

3. **`state["telemetry"]` nested shape.** `sensor.py` and the rate math in
   `__init__.py` (lines ~326–433) are keyed to
   `telemetry.interfaces.{name}.{counter}`,
   `telemetry.gateways.{name}.{prop}`,
   `telemetry.openvpn.servers.{vpnid}.{prop}`, `telemetry.cpu.*`,
   `telemetry.memory.*`, `telemetry.system.*`, `telemetry.filesystems[]`,
   `telemetry.wan_ip`, `telemetry.pfblockerng.*`. The new client should rebuild
   this exact dict from the decomposed REST calls in an internal
   `_build_telemetry()` adapter, so `sensor.py` / `const.py` do not all churn at
   once. Prune the `SENSOR_TYPES` entries whose source no longer exists (list
   under "Confirmed breaking changes").

4. **Entity `unique_id` roots.** `slugify(system_info["netgate_device_id"])` feeds
   every entity's `unique_id` and the device-registry identifier
   ([__init__.py:510](custom_components/pfsense_rest/__init__.py#L510),
   [device_tracker.py:44](custom_components/pfsense_rest/device_tracker.py#L44)); rule
   switches key off `tracker`, NAT switches off `created.time`, CARP sensors off
   `uniqid`. **All four values are still exposed by REST** (`netgate_id`,
   `tracker`, `created_time`, `uniqid`), so no entity-registry migration is
   needed — only the config-entry password→api_key migration.

## Actually-consumed client surface

Roughly half of the old client is dead code — not referenced anywhere outside
`custom_components/pfsense_rest/pypfsense/`. **Do not port** `get_gateways`,
`get_gateway`, `get_gateway_status`, `get_gateways_status`, `get_virtual_ips`,
`get_carp_interface_status`, `get_interface`, `get_interface_by_description`,
`get_configured_interface_descriptions`, `get_interfaces`, `arp_get_mac_by_ip`,
`get_system_serial`, `get_netgate_device_id`, `get_firmware_update_info` (as its
own call). Interface/gateway/VIP data all arrives through `get_telemetry()` today.

The methods the integration actually calls, and their REST replacements:

### System identity & version

- `get_system_info()` → `GET /api/v2/status/system`
  → `{platform, serial, netgate_id, uptime, bios_*, kernel_pti, mds_mitigation,
  temp_c, temp_f, cpu_model, cpu_load_avg[3], cpu_count, cpu_usage, mbuf_usage,
  mem_usage, swap_usage, disk_usage}` — plus `GET /api/v2/system/hostname`
  → `{hostname, domain}`. Build
  `system_info = {hostname, domain, serial, netgate_device_id: <netgate_id>, platform}`.
- `get_host_firmware_version()` → `GET /api/v2/system/version`
  → `{version:"26.07-RELEASE", base:"26.07", patch:"0", buildtime:"20260807-1926"}`.
  `PfSenseEntity.device_info` currently reads
  `host_firmware_version["platform"]` and `["firmware"]["version"]` — remap:
  `platform` from `/status/system`, version string from here.

### Telemetry — `get_telemetry()` decomposes into

- `GET /api/v2/status/system` — CPU / mem / temp / load / uptime / mbuf / swap /
  disk. **All usage figures are pre-computed floats (percent).** `cpu_usage`
  replaces the two-snapshot tick-delta computation in `__init__.py` (delete lines
  ~326–354 that maintain `telemetry.cpu.used_percent` from `ticks.total/idle`).
  `cpu_load_avg` is `[one_minute, five_minute, fifteen_minute]`. `uptime` is a
  **human string** ("10 Days 08 Hours 14 Minutes 51 Seconds") — no epoch
  `boottime`. `mbuf_usage` / `swap_usage` were `null` on the Netgate 6100 test box.
- `GET /api/v2/status/interfaces` →
  `[{id, name, descr, hwif, macaddr, mtu, enable, status, ipaddr, subnet,
  linklocal, ipaddrv6, subnetv6, inerrs, outerrs, collisions, inbytes,
  inbytespass, outbytes, outbytespass, inpkts, inpktspass, outpkts, outpktspass,
  dhcplink, media, gateway, gatewayv6}]`. Key the telemetry dict by `name`
  (= old `ifname`). **No `*block` counters** (`inbytesblock` etc.) → drop the
  interface block-traffic sensors. `if` is `hwif` now.
- `GET /api/v2/status/gateways` →
  `[{id, name, srcip, monitorip, delay, stddev, loss, status, substatus}]`. Key by
  `name`. The old `gateways_detail` extras (`weight`, `interface`, `isdefaultgw`,
  `gateway`) come from `GET /api/v2/routing/gateways` +
  `GET /api/v2/routing/gateway/default` (`{defaultgw4, defaultgw6}` — compute
  `isdefaultgw` by comparing names).
- `GET /api/v2/status/openvpn/servers` → **LIVE-CHECK**. Schema:
  `[{name, mode, port, vpnid, mgmt, conns:[{common_name, bytes_recv, bytes_sent,
  connect_time, ...}], routes:[...]}]`. Build
  `{name, vpnid, connected_client_count: len(conns),
  total_bytes_recv: sum(bytes_recv), total_bytes_sent: sum(bytes_sent)}` keyed by
  `vpnid`, matching the old shape.
- `wan_ip` → from `/api/v2/status/interfaces` where `name == "wan"`, field
  `ipaddr` (fallback string "Disconnected" as today).
- `pfblockerng` dnsbl / ip block counts → **no endpoint**. Either
  `POST /api/v2/diagnostics/command_prompt {"command":"wc -l < /var/log/pfblockerng/dnsbl.log"}`
  (output is capped at 1024 chars — fine for an integer) or drop the two sensors.
- No REST source for: mbuf used/total counts, memory byte breakdown
  (`physmem`/`usermem`/`realmem`/`swap_total`/`swap_reserved`), CPU frequency,
  per-filesystem disk usage, epoch `boottime`. Drop those `SENSOR_TYPES`.
- Consider `POST /api/v2/graphql` to pull `status/system` + `status/interfaces` +
  `status/gateways` in a single request and cut the poll round-trip count.

### Services

- `get_services()` → `GET /api/v2/status/services` →
  `[{id, name, description, enabled, status}]` (`status` is a bool). Note: the
  DHCP service is `kea-dhcp4` (Kea), not `dhcpd`. **LIVE-CHECK** how OpenVPN
  instances appear — `switch.py` keys OpenVPN service switches off
  `service["vpnid"]` + `service["description"]`; if the list has no `vpnid` the
  special-casing in `switch.py` / `sensor.py` must change.
- `start_service` / `stop_service` / `restart_service` →
  `POST /api/v2/status/service {"id": <int>, "action": "start"|"stop"|"restart"}`.
  `restart_service_if_running` = read `status`, then restart if true. Drop the
  `vpnid` / `vpnmode` / `mode` munging unless LIVE-CHECK shows OpenVPN still needs it.

### DHCP leases

- `get_dhcp_leases()` → `GET /api/v2/status/dhcp_server/leases` →
  `[{id, ip, mac, hostname, if, starts, ends, active_status, online_status, descr}]`.
- `__init__.py` lease-stats loop: `lease["act"]` → `active_status` (skip
  `"expired"`; other values seen: `static`, `active`), `lease["online"]` →
  `online_status` (values seen: `active/online`, `idle/offline` — the existing
  match lists already cover them).
- `config_flow.py` device picker and `device_tracker.py` read `mac-address` /
  `ip-address` — but they read those from the **ARP table**, not leases (see next).

### ARP table / device tracker

- `get_arp_table()` → `GET /api/v2/diagnostics/arp_table` →
  `[{id, hostname, ip_address, mac_address, interface, type, permanent,
  dnsresolve, expires}]`. Renames in `config_flow.py` + `device_tracker.py`:
  `ip-address` → `ip_address`, `mac-address` → `mac_address`. `hostname` is still
  `"?"` when unknown (keep the `.strip("?")`). `interface` is the description
  ("LAN") now. `expires` is a string ("Expires in 411 seconds").
- `delete_arp_entry(ip)` → `DELETE /api/v2/diagnostics/arp_table/entry?id=<id>`.
  **LIVE-CHECK** whether `id` accepts an IP string; if not, GET the table, find
  the row by `ip_address`, DELETE by numeric `id` (extra round-trip). This is
  called per connected tracked device per poll in
  [device_tracker.py:315](custom_components/pfsense_rest/device_tracker.py#L315) —
  reconsider (only on transition to disconnected, or drop the behaviour).

### Gateways

- `set_default_gateway(gw, ip_version)` →
  `PATCH /api/v2/routing/gateway/default {"defaultgw4"|"defaultgw6": "<name>"}`
  then `POST /api/v2/routing/apply`. Replaces the old raw-PHP
  `write_config` + `system_routing_configure()` + … block.

### Firewall / NAT rule switches

- Lists: `GET /api/v2/firewall/rules`, `GET /api/v2/firewall/nat/port_forwards`,
  `GET /api/v2/firewall/nat/outbound/mappings` (note "mappings", not "rule").
  Each item has `id` (array index), `disabled` (real **bool** now, was `""`
  presence), `descr`, `associated_rule_id`, `created_time` (int), and — rules
  only — `tracker` (int).
- `switch.py` construction: firewall rules keep matching on `tracker`; NAT keeps
  matching on `created.time` → `created_time` (same unix value). Slugified
  `unique_id` keys are unchanged. `is_on` = `not disabled`.
- enable/disable → `PATCH /api/v2/firewall/rule {"id": <int>, "disabled": <bool>}`
  then `POST /api/v2/firewall/apply`. Same pattern for `nat/port_forward` and
  `nat/outbound/mapping`. **`PATCH` takes no `?apply=` param — the separate apply
  call is mandatory.** Server-side `query[...]` filtering was unreliable in
  testing (returned unfiltered results); keep finding rules client-side.
- **`disabled` is unreliable on read** — pfRest reports `false` for rules
  disabled via the pfSense GUI (see "Findings from live hardware"). `is_on`
  looks backwards for those rules and there is no client-side fix.
- **`statetype` gotcha on write** — a bare `{"id", "disabled"}` PATCH 400s with
  `FIELD_EMPTY_NOT_ALLOWED` on rules whose `statetype` is blank; the client
  backfills `"statetype": "keep state"`. Same section.

### Aliases

- `update_alias_address(name, address, action)` → `GET /api/v2/firewall/aliases`,
  find by `name`, then
  `PATCH /api/v2/firewall/alias {"id": <int>, "address": [...], "detail": [...]}`
  (`address` and `detail` are **real JSON arrays** now — no more space / `||`
  joins), then `POST /api/v2/firewall/apply`, then kill states for the address
  (see State table).

### CARP / virtual IPs

- `get_carp_status()` → `GET /api/v2/status/carp` →
  `{enable: <bool>, maintenance_mode: <bool>}`.
  `PfSenseCarpStatusBinarySensor` uses this as a bool → use `enable`
  (or `enable and not maintenance_mode`).
- `get_carp_interfaces()` → `GET /api/v2/firewall/virtual_ips`, filter
  `mode == "carp"` →
  `[{uniqid, mode, interface, type, subnet, subnet_bits, descr, vhid, advbase,
  advskew, carp_status, carp_mode, carp_peer}]`. `carp_status` is inline, so the
  old per-VIP status call collapses away. **LIVE-CHECK** the `carp_status` value
  vocabulary (MASTER / BACKUP / INIT?) — no VIPs on the test box. `sensor.py`
  keys off `uniqid` (preserved) and reads `vhid` / `advskew` / `advbase` /
  `subnet` / `subnet_bits` (all present); `type` is present too.

### State table

- `reset_state_table()` → `DELETE /api/v2/firewall/states` — pass **`limit=0`**
  ("no limit"; a single call clears everything). The default page is 100.
- `kill_states(source, destination)` — still uses `pfctl -k` via
  `command_prompt` (the client keeps this for the service). For the
  rule-switch state reset, `kill_states_for_rule` instead uses
  `DELETE /api/v2/firewall/states?{source,destination}__startswith=<prefix>`
  with `limit=0` — the prefix filter is confirmed working on hardware (see
  "Findings from live hardware"). `startswith` can't express `/25`-style
  networks or IPv6, which that path deliberately skips.

### System control

- `system_reboot()` → `POST /api/v2/diagnostics/reboot` (empty body). The old
  `fsck` / `reroot` modes are not supported — drop them or shell out via
  `command_prompt`. Expect the connection to drop mid-request.
- `system_halt()` → `POST /api/v2/diagnostics/halt_system` (empty body).

### Wake-on-LAN

- `send_wol(interface, mac)` →
  `POST /api/v2/services/wake_on_lan/send {"interface": ..., "mac_addr": ...}`.
  The endpoint handles the subnet-broadcast detail server-side.

### DNS servers (wan_ip sensor attributes)

- `config.system.dnsserver` → `GET /api/v2/system/dns` →
  `{dnsallowoverride, dnslocalhost, dnsserver: [...]}`.

### exec services

- `exec_command(command, background)` →
  `POST /api/v2/diagnostics/command_prompt {"command": ...}` →
  `{output, result_code}` (output truncated at 1024 chars). No `background`
  equivalent — append `&` to the command string, or drop the flag.
- `exec_php(script)` → **no equivalent. Remove the service.** Breaking change.

### Notices — removed

There is no endpoint for `are_notices_pending` / `get_notices` / `file_notice` /
`close_notice`. **Remove** `PfSensePendingNoticesPresentBinarySensor`, the
`close_notice` and `file_notice` services, and the `notices` key in the poll
state. (Weak optional substitute: `GET /api/v2/status/logs/system`.)

### Firmware update entity — degraded

- No base-system "update available" flag anywhere.
  `GET /api/v2/system/packages` is add-on packages only
  (`{name, installed_version, latest_version, update_available}`) and **returns
  HTTP 500 (`MODELSET_FIRST_REQUESTED_WITH_NO_MODEL_OBJECTS`) when no packages are
  installed** — must be caught. `GET /api/v2/system/package/available` lists the
  catalogue.
- `upgrade_firmware()` + `pid_is_running()` → `POST /api/v2/system/update`
  triggers an upgrade with no PID / progress reporting.
- Options: **(a)** make `update.py` read-only (drop `UpdateEntityFeature.INSTALL`;
  show installed vs latest where available); **(b)** drive `pfSense-upgrade -c` /
  `-d` through `command_prompt` and parse; **(c)** drop the platform. Recommend
  (a) for the first release.

## Confirmed breaking changes (changelog / README)

1. Authentication is now an **API key**, not username/password. Existing config
   entries require re-auth (a key cannot be derived from a stored password).
2. The API may be on a **non-standard port** — it must be included in the URL.
3. `pfsense.exec_php` service removed.
4. Notices removed: `binary_sensor.<device>_pending_notices_present`,
   `pfsense.close_notice`, `pfsense.file_notice`.
5. Sensors removed (no REST data source): Memory Buffers used/total/percent,
   Memory Physmem/Usermem/Realmem/Swap Total/Swap Reserved, CPU Frequency
   Current/Max, per-filesystem "Filesystem Used Percentage", System Boottime,
   interface `*block` traffic counters (in/out bytes & packets blocked).
6. `update` entity loses one-click install (becomes read-only) unless implemented
   via `command_prompt`.
7. `pfsense.system_reboot` loses the `fsck` / `reroot` modes.
8. pfBlockerNG block-count sensors depend on a `command_prompt` log grep; they are
   dropped if that privilege is not granted to the API key's user.

## Config entry & migration

- `const.py`: add `CONF_API_KEY`. Keep `CONF_USERNAME` optional/informational or
  remove it. Remove password constants from the flow.
- `config_flow.py` `VERSION` 2 → 3. `async_migrate_entry`: for v2 entries, drop
  `CONF_PASSWORD` and trigger reauth (`ConfigEntryAuthFailed` / a `reauth` step)
  so the user pastes an API key. The unique id stays `slugify(<netgate_id>)`,
  which equals the old `slugify(netgate_device_id)` value, so entities re-attach
  cleanly.
- Add a `reauth` step to the config flow.

## Async client shape

- `pypfsense.Client` methods become `async def`, using a shared
  `aiohttp.ClientSession` from `async_get_clientsession(hass)`.
- `PfSenseData.update()` becomes async; fan out the independent reads
  (`status/system`, `status/interfaces`, `status/services`, `status/gateways`,
  `status/openvpn/servers`, `status/dhcp_server/leases`, `status/carp`,
  `firewall/virtual_ips`, `firewall/rules`, `nat/*`, `system/dns`) with
  `asyncio.gather`. Device-tracker scope fetches only `diagnostics/arp_table`.
- Remove `hass.async_add_executor_job` wrappers in `__init__.py` and
  `config_flow.py`. Remove `_apply_timeout` (use `aiohttp.ClientTimeout`).
- One `asyncio.Lock` around every write→`/apply` sequence.
- `manifest.json` needs no new `requirements` entry (`aiohttp` is in HA core).
  **Keep `mac-vendor-lookup`** — it is OUI lookup for the device tracker and is
  unrelated to the transport.

## Manifest / housekeeping

All done — recorded here for history:

- `manifest.json` `documentation` / `issue_tracker` now point at
  `nolsen311/Pfsense-REST`; `codeowners` is `@nolsen311`.
- `respx` → `aioresponses` in the test requirements.
- The `ai_engineer/` directory and its GitHub Actions were removed.
- `README.md` was rewritten for REST v2 and carries the fork-origin / de-fork
  note; the badges point at `nolsen311/Pfsense-REST` and the real workflows.

## Phased order (all shipped in `v0.10.0`)

All seven phases are complete; kept for the record.

1. **Auth / connection layer + async `pypfsense` skeleton + config flow.** API-key
   entry, non-standard port, reauth step, error mapping, v3 migration. Get "add
   integration" working end-to-end against the live box.
2. **Core status.** `status/system` (identity + telemetry base), `status/interfaces`,
   `status/services`, `status/gateways`. Build the `_build_telemetry()` adapter
   here. Integration boots; core sensors / service switches populate.
3. **`config` blob removal.** `firewall/rules` + `nat/*` list fetches + `switch.py`
   entity-construction rewrite; `system/dns` for the wan_ip attributes.
4. **DHCP leases + ARP** (device-tracker coordinator; field renames).
5. **Remaining telemetry.** OpenVPN status, load average, temperature, optional
   pfBlockerNG grep; prune dead `SENSOR_TYPES` and their entities.
6. **Actions.** gateway default + `routing/apply`, WOL, reboot/halt, state table,
   alias update + `firewall/apply`, `exec_command`. Drop `exec_php` and notices.
7. **`update.py` read-only. README + manifest + changelog.**

## Testing

See "Project state & conventions → Tests" above for how the suite is wired
today. Original intent, still valid:

- `aioresponses` for request-construction, envelope-parsing, and error-handling
  unit tests — all coverable without hardware.
- Not unit-testable: that a `PATCH` + `/apply` actually commits on-box; the
  OpenVPN / CARP / package response shapes (absent on the test box). Smoke-test
  those on real hardware. The state-table `__startswith` delete and the
  `disabled` / `statetype` behaviours *were* verified on hardware — see
  "Findings from live hardware".

## Reference

- Live box: `https://<firewall>:8444/api/v2` — schema at
  `/api/v2/schema/openapi`, Swagger UI at `/api/v2/documentation`.
- Package: https://github.com/pfrest/pfSense-pkg-RESTAPI (v2.10.2 on the box,
  v2.11.0 latest) — docs https://pfrest.org — EOL notice: discussion #962
- Netgate official API: https://github.com/Netgate/pfsense-api
  (`pfapi_openapi.yml`), docs https://netgate.github.io/pfsense-api
- Netgate blog feed: https://www.netgate.com/blog/rss.xml
- GraphQL: `POST /api/v2/graphql`
- Ansible collection with request/response examples:
  https://github.com/pfrest/ansible-collection-pfsense
