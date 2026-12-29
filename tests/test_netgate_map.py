"""Netgate API response mapping (shapes from a 26.07 box, values made up)."""

import base64
import json
import time

import aiohttp
from aioresponses import aioresponses
import pytest

from custom_components.pfsense_rest.pypfsense import (
    NetgateClient,
    PfSenseAPIError,
    netgate_map as nm,
)

STATUS = {
    "host": "fw.example.lan",
    "ndi": "abc",
    "prod": "pfSense",
    "cores": 4,
    "cpu": "Intel(R) Atom(TM) CPU C3558 @ 2.20GHz",
    "ram": 8_000_000_000,
    "fram": 6_000_000_000,
    "swap": 0,
    "fswap": 0,
    "up": "83 days, 4 hours, 12 minutes",
}
INTERFACES = {
    "interfaces": [
        {
            "identity": "wan",
            "assigned_name": "WAN",
            "device": "igc3",
            "mac_address": "00:08:A2:00:00:01",
            "status": "up",
            "enabled": True,
            "ip_address": "203.0.113.7",
            "in_bytes": 1000,
            "in_bytes_pass": 900,
            "in_bytes_block": 100,
            "out_bytes": 500,
            "out_bytes_pass": 500,
            "in_packets": 10,
            "in_packets_pass": 9,
            "out_packets": 5,
            "out_packets_pass": 5,
            "in_errors": 0,
            "out_errors": 1,
            "collisions": 0,
        },
        {"identity": "opt2", "assigned_name": "DMZ", "status": "disabled"},
        {"assigned_name": "no identity"},
    ]
}
GATEWAYS = {
    "gateways": [
        {
            "name": "WAN_DHCP",
            "status": "Online",
            "delay": "14.995ms",
            "stddev": "3.523ms",
            "loss": "0.0%",
            "monitor": "203.0.113.1",
            "defaultgw": True,
        }
    ]
}


def test_number_parses_units() -> None:
    """Latency/loss strings and scientific notation become floats."""
    assert nm.number("14.995ms") == 14.995
    assert nm.number("0.0%") == 0.0
    assert nm.number("3.416e+04") == 34160.0
    assert nm.number(7) == 7.0
    assert nm.number("") is None
    assert nm.number(None) is None
    assert nm.number(True) is None


def test_monitoring_latest_takes_last_numeric_bucket() -> None:
    """One CSV row per series; the newest bucket may be empty."""
    body = {
        "dataseries": ["user", "nice", "system", "interrupt", "processes"],
        "data_format": "csv",
        "data": [
            "4.489,7.271,3,",
            "0,0,0,",
            "0.2649,0.7838,1.6,",
            "0.02,0.18,0.2,",
            "467,467,467,",
        ],
    }
    assert nm.monitoring_latest(body) == {
        "user": 3.0,
        "nice": 0.0,
        "system": 1.6,
        "interrupt": 0.2,
        "processes": 467.0,
    }
    assert nm.monitoring_latest({"dataseries": ["x"], "data": [",,"]}) == {}
    assert nm.monitoring_latest(None) == {}


def test_build_telemetry() -> None:
    """System figures, interfaces and gateways land under pfrest's keys."""
    t = nm.build_telemetry(
        STATUS,
        INTERFACES,
        GATEWAYS,
        {"WAN_DHCP": {"isdefaultgw": True}},
        {"servers": []},
        {"user": 3.0, "nice": 0.0, "system": 1.6, "interrupt": 0.2},
        {"thermal_tz0": 26.9, "cpu_0": 46.0, "cpu_1": 47.0},
        {"current": 34160, "cache": 0, "total": 34160, "max": 1_000_000},
    )
    assert t["cpu"] == {
        "used_percent": 4.8,
        "count": 4,
        "model": STATUS["cpu"],
    }
    assert t["memory"] == {"used_percent": 25.0, "swap_used_percent": None}
    assert t["mbuf"] == {"used_percent": 3.42}
    assert t["system"]["temp"] == 47.0  # hottest core, like pfrest
    assert t["system"]["uptime"] == STATUS["up"]
    assert t["system"]["load_average"] == {
        "one_minute": None,
        "five_minute": None,
        "fifteen_minute": None,
    }
    assert t["wan_ip"] == "203.0.113.7"

    wan = t["interfaces"]["wan"]
    assert set(t["interfaces"]) == {"wan", "opt2"}
    assert (wan["ifname"], wan["descr"], wan["hwif"]) == ("wan", "WAN", "igc3")
    assert wan["macaddr"] == "00:08:a2:00:00:01"
    assert (wan["inbytes"], wan["inbytespass"], wan["inbytesblock"]) == (1000, 900, 100)
    assert (wan["inpkts"], wan["outerrs"], wan["status"]) == (10, 1, "up")

    gw = t["gateways"]["WAN_DHCP"]
    assert gw["status"] == "online"
    assert (gw["delay"], gw["stddev"], gw["loss"]) == (14.995, 3.523, 0.0)
    assert gw["monitorip"] == "203.0.113.1"
    assert gw["srcip"] is None
    assert gw["substatus"] == "none"
    assert t["gateways_detail"] == {"WAN_DHCP": {"isdefaultgw": True}}


def test_build_telemetry_without_optional_parts() -> None:
    """Missing series and no WAN leave values empty rather than failing."""
    t = nm.build_telemetry({}, {"interfaces": []}, {}, {}, None, {}, {}, {})
    assert t["cpu"]["used_percent"] is None
    assert t["memory"]["used_percent"] is None
    assert t["mbuf"]["used_percent"] is None
    assert t["system"]["temp"] is None
    assert t["wan_ip"] == "Disconnected"
    assert (
        nm.build_telemetry({}, {}, {}, {}, None, {}, {"thermal_tz0": 30}, {})["system"][
            "temp"
        ]
        == 30
    )


def test_openvpn_servers() -> None:
    """Servers are keyed by vpnid with client counts and byte totals."""
    openvpn = {
        "servers": [
            {
                "vpnid": "1",
                "name": "road warrior",
                "conns": [
                    {"bytes_recv": 100, "bytes_sent": 10},
                    {"bytes_recv": "50", "bytes_sent": None},
                ],
            }
        ]
    }
    t = nm.build_telemetry({}, {}, {}, {}, openvpn, {}, {}, {})
    assert t["openvpn"]["servers"]["1"] == {
        "name": "road warrior",
        "vpnid": "1",
        "connected_client_count": 2,
        "total_bytes_recv": 150,
        "total_bytes_sent": 10,
    }


def test_gateways_detail() -> None:
    """Interface is the identity; default flag from either source."""
    body = {
        "defaults": {"defaultgw4": "WAN_DHCP", "defaultgw6": ""},
        "gateways": [
            {
                "name": "WAN_DHCP",
                "interface": "igc3",
                "interface_identity": "wan",
                "weight": "1",
                "gateway": "dynamic",
                "isdefaultgw": False,
            },
            {"name": "BACKUP", "interface_identity": "opt1", "isdefaultgw": False},
        ],
    }
    out = nm.gateways_detail(body)
    assert out["WAN_DHCP"]["interface"] == "wan"
    assert out["WAN_DHCP"]["isdefaultgw"] is True
    assert out["BACKUP"]["isdefaultgw"] is False
    assert nm.gateways_detail(None) == {}


def test_services_and_dns() -> None:
    """Services keep their fields; DNS servers become IP strings."""
    svcs = nm.services(
        {
            "services": [
                {"name": "unbound", "status": True, "vpnid": "", "description": "DNS"},
                {"name": "ntpd", "running": False},
            ]
        }
    )
    assert [(s["name"], s["status"]) for s in svcs] == [
        ("unbound", True),
        ("ntpd", False),
    ]
    assert nm.dns_servers(
        {"dnsservers": [{"ip": "1.1.1.1", "gw": "", "name": ""}, {"ip": ""}, "9.9.9.9"]}
    ) == ["1.1.1.1", "9.9.9.9"]
    assert nm.dns_servers({}) == []


def test_dhcp_leases() -> None:
    """Leases get pfrest's names; static reservations are 'static'."""
    leases = nm.dhcp_leases(
        {
            "v4leases": [
                {
                    "ip": "10.0.0.5",
                    "mac": "AA:BB:CC:00:00:01",
                    "host": "laptop",
                    "assigned_intf": "LAN",
                    "start": "2026/11/17 10:00:00",
                    "end": "2026/11/17 12:00:00",
                    "state": "active",
                    "type": "dynamic",
                    "online_status": "online",
                },
                {
                    "ip": "10.0.0.6",
                    "type": "static",
                    "state": "idle",
                    "online_status": "offline",
                },
            ]
        }
    )
    first, second = leases
    assert first["mac"] == "aa:bb:cc:00:00:01"
    assert (first["hostname"], first["if"], first["starts"]) == (
        "laptop",
        "LAN",
        "2026/11/17 10:00:00",
    )
    assert (first["active_status"], first["online_status"]) == ("active", "online")
    assert (second["active_status"], second["online_status"]) == ("static", "offline")


def test_arp_table() -> None:
    """ARP rows get ip_address/mac_address; unknown hostnames are '?'."""
    rows = nm.arp_table(
        {
            "arp": [
                {
                    "ip": "10.0.0.5",
                    "mac": "AA:BB:CC:00:00:01",
                    "interface": "LAN",
                    "dnsresolve": "laptop",
                    "expires": "Expires in 499 seconds",
                },
                {
                    "ip": "10.0.0.1",
                    "mac": "aa:bb:cc:00:00:02",
                    "dnsresolve": "",
                    "expires": "Permanent",
                },
            ]
        }
    )
    assert rows[0]["ip_address"] == "10.0.0.5"
    assert rows[0]["mac_address"] == "aa:bb:cc:00:00:01"
    assert rows[0]["hostname"] == "laptop"
    assert rows[0]["permanent"] is False
    assert (rows[1]["hostname"], rows[1]["permanent"]) == ("?", True)


def _rule(tracker, rid, **kw):
    return {
        "rule": {
            "tracker": tracker,
            "id": rid,
            "readonly": False,
            "disabled": False,
            **kw,
        }
    }


def test_filter_rules() -> None:
    """System rules dropped, floating de-duplicated, trackers as ints."""
    rules = nm.filter_rules(
        {
            "lan": {
                "entries": [
                    {"separator": {"id": "s1", "text": "--"}},
                    _rule("10000-10999", "", readonly=True),
                    _rule(
                        "1700000001", "lan_1700000001", descr="allow", interface="LAN"
                    ),
                    _rule("1700000002", "lan_1700000002", disabled=True),
                    _rule("1700000003", "lan_1700000003", associated_rule_id="nat_1"),
                ]
            },
            "floating": {"entries": [_rule("1700000009", "fl_1", floating=True)]},
            "wan": {"entries": [_rule("1700000009", "fl_1", floating=True)]},
        }
    )
    by_tracker = {r["tracker"]: r for r in rules}
    assert sorted(by_tracker) == [1700000001, 1700000002, 1700000003, 1700000009]
    assert by_tracker[1700000001]["interface"] == "lan"
    assert by_tracker[1700000001]["interface_name"] == "LAN"
    assert by_tracker[1700000002]["disabled"] is True
    assert by_tracker[1700000003]["associated_rule_id"] == "nat_1"
    assert by_tracker[1700000001]["associated_rule_id"] is None
    assert by_tracker[1700000009]["interface"] == "floating"


def test_nat_rules() -> None:
    """created.time becomes pfrest's int created_time; disabled defaults False."""
    pf = nm.nat_port_forwards(
        {
            "rules": [
                {
                    "rule": {
                        "id": "1",
                        "created": {"time": "1712345678"},
                        "disabled": True,
                    }
                },
                {"separator": {"id": "x"}},
            ]
        }
    )
    assert [(r["created_time"], r["disabled"]) for r in pf] == [(1712345678, True)]
    out = nm.nat_outbound(
        {
            "rules": [{"id": "o1", "created": {"time": "1712345679"}, "descr": "x"}],
            "automatic_rules": [{"id": "auto"}],
        }
    )
    assert [(r["created_time"], r["disabled"]) for r in out] == [(1712345679, False)]


def test_carp() -> None:
    """CARP state and VIPs with status matched by address; passwords dropped."""
    assert nm.carp_enabled({"enabled": True, "maintenancemode_enabled": False})
    assert not nm.carp_enabled({"enabled": True, "maintenancemode_enabled": True})
    assert not nm.carp_enabled(None)

    vips = {
        "virtualips": [
            {
                "mode": "carp",
                "uniqid": "u1",
                "interface": "lan",
                "vhid": "1",
                "advskew": "0",
                "advbase": "1",
                "subnet": "10.0.0.254/24",
                "descr": "gw",
                "password": "secret",
            },
            {"mode": "ipalias", "uniqid": "u2"},
        ]
    }
    status = {"vips": [{"virtual_ip": "10.0.0.254", "status": "master"}]}
    (vip,) = nm.carp_interfaces(vips, status)
    assert vip["uniqid"] == "u1"
    assert (vip["subnet"], vip["subnet_bits"], vip["type"]) == (
        "10.0.0.254",
        24,
        "single",
    )
    assert vip["status"] == "MASTER"
    assert "password" not in vip
    assert nm.carp_interfaces(vips, {})[0]["status"] is None


# ------------------------------------------------------------ client reads

BASE = "https://pf.example:8443"
API = f"{BASE}/api"


def _jwt() -> str:
    payload = base64.urlsafe_b64encode(
        json.dumps({"exp": int(time.time()) + 300}).encode()
    ).decode()
    return f"h.{payload.rstrip('=')}.s"


@pytest.fixture
async def client():
    """A logged-in-on-demand Netgate client."""
    async with aiohttp.ClientSession() as session:
        yield NetgateClient(BASE, session, username="u", password="p")


async def test_filter_rules_cover_disabled_interfaces_and_floating(client) -> None:
    """Rules come from status interfaces + listing groups + floating; errors skipped."""
    with aioresponses() as m:
        m.post(f"{API}/login", payload={"token": _jwt()})
        m.get(
            f"{API}/firewall/rules/interface",
            payload={
                "interface_mappings": {
                    "LAN": {"ident": "lan"},
                    "G": {"ident": "LANGroup"},
                }
            },
        )
        m.get(
            f"{API}/system/interfaces/status",
            payload={"interfaces": [{"identity": "lan"}, {"identity": "opt2"}]},
        )
        m.get(
            f"{API}/firewall/rules/interface/lan",
            payload={"entries": [_rule("1", "lan_1")]},
        )
        m.get(
            f"{API}/firewall/rules/interface/opt2",
            payload={"entries": [_rule("2", "opt2_2")]},
        )
        m.get(
            f"{API}/firewall/rules/interface/LANGroup",
            status=400,
            payload={
                "errcode": 400,
                "errmsg": "failed to get device name: interface not found",
            },
        )
        m.get(
            f"{API}/firewall/rules/interface/floating",
            payload={"entries": [_rule("3", "f_3")]},
        )

        rules = await client.get_filter_rules()

    assert sorted((r["tracker"], r["interface"]) for r in rules) == [
        (1, "lan"),
        (2, "opt2"),
        (3, "floating"),
    ]


async def test_filter_rules_fail_when_no_interface_answers(client) -> None:
    """If every per-interface read fails, the capability fails."""
    with aioresponses() as m:
        m.post(f"{API}/login", payload={"token": _jwt()})
        m.get(f"{API}/firewall/rules/interface", payload={})
        m.get(f"{API}/system/interfaces/status", payload={"interfaces": []})
        m.get(
            f"{API}/firewall/rules/interface/floating",
            status=500,
            payload={"errmsg": "x"},
        )
        with pytest.raises(PfSenseAPIError):
            await client.get_filter_rules()


async def test_telemetry_survives_missing_optional_parts(client) -> None:
    """Monitoring/OpenVPN/gateway-config failures leave values empty, not an error."""
    with aioresponses() as m:
        m.post(f"{API}/login", payload={"token": _jwt()})
        m.get(f"{API}/system/status", payload={"status": STATUS})
        m.get(f"{API}/system/interfaces/status", payload=INTERFACES)
        m.get(f"{API}/system/gateways/status", payload=GATEWAYS)
        m.get(f"{API}/system/gateways", status=403, payload={"errmsg": "forbidden"})
        m.get(f"{API}/vpn/openvpn/status", status=500, payload={"errmsg": "x"})
        m.get(f"{API}/controller/stats", status=403, payload={"errmsg": "forbidden"})
        m.post(
            f"{API}/system/monitoring",
            payload={"dataseries": ["user"], "data": ["5,"]},
            repeat=True,
        )
        # No core temperatures in the datasets, so the shell fallback runs; it
        # is denied here and must not fail the poll.
        m.post(f"{API}/diag/cmd/shell", status=403, payload={"errmsg": "forbidden"})
        t = await client.get_telemetry()
    assert t["interfaces"]["wan"]["inbytes"] == 1000
    assert t["gateways"]["WAN_DHCP"]["status"] == "online"
    assert t["gateways_detail"] == {}
    assert t["openvpn"] == {"servers": {}}
    assert t["cpu"]["used_percent"] == 5.0
    assert t["system"]["load_average"]["one_minute"] is None


def test_firmware_update_info() -> None:
    """``/system/update`` maps to the base shape the update entity reads."""
    body = {
        "firmware_branch": "26.07",
        "boot_env": "default_1",
        "curr_base_system": "26.07",
        "latest_base_system": "26.10",
        "update_check_error": "",
        "status_message": "Update available.",
        "messages": ["noise"],
    }
    assert nm.firmware_update_info(body) == {
        "base": {
            "installed_version": "26.07",
            "version": "26.10",
            "status_message": "Update available.",
            "check_error": None,
            "firmware_branch": "26.07",
            "boot_env": "default_1",
        }
    }
    assert nm.firmware_update_info({"status_message": "x"}) is None
    assert nm.firmware_update_info(None) is None


def test_load_average_from_controller_stats() -> None:
    """Newest sample is the 1-minute load; 5/15 are exponential averages."""
    assert nm.load_average({"cpu_load": [100] * 60}) == {
        "one_minute": 1.0,
        "five_minute": 1.0,
        "fifteen_minute": 1.0,
    }
    rising = nm.load_average({"cpu_load": [0] * 59 + [300]})
    assert rising["one_minute"] == 3.0
    assert 0 < rising["fifteen_minute"] < rising["five_minute"] < 3.0
    assert nm.load_average({"cpu_load": []}) is None
    assert nm.load_average(None) is None
    t = nm.build_telemetry({}, {}, {}, {}, None, {}, {}, {}, rising)
    assert t["system"]["load_average"] == rising
    t = nm.build_telemetry({}, {}, {}, {}, None, {}, {}, {})
    assert t["system"]["load_average"]["one_minute"] is None


def test_installed_packages() -> None:
    """Catalog ``version`` vs ``installed_version`` decides the update flag."""
    body = {
        "packages": [
            {
                "name": "pfSense-pkg-System_Patches",
                "internal_name": "System_Patches",
                "installed_version": "2.3.5_1",
                "available_version": "",
                "version": "2.3.6",
                "update_available": False,
                "category": "sysutils",
                "descr": "patches",
            },
            {
                "name": "pfSense-pkg-acme",
                "internal_name": "acme",
                "installed_version": "1.3.2",
                "version": "1.3.2",
            },
            {"name": "broken", "installed_version": ""},
        ]
    }
    patches, acme = nm.installed_packages(body)
    assert patches == {
        "name": "System_Patches",
        "package": "pfSense-pkg-System_Patches",
        "descr": "patches",
        "category": "sysutils",
        "installed_version": "2.3.5_1",
        "latest_version": "2.3.6",
        "update_available": True,
    }
    assert (acme["latest_version"], acme["update_available"]) == ("1.3.2", False)
    assert nm.installed_packages(None) == []


_DYNDNS_BODY = {
    "dyndnses": [
        {
            "id": "0",
            "enable": True,
            "type": "cloudflare",
            "interface": "wan",
            "host": "@",
            "domainname": "example.com",
            "username": "USER",
            "password": "SECRET",
            "updateurl": "https://x/?token=TOKEN",
            "descr": "",
            "status": "",
            "ip": "",
        },
        {
            "id": "1",
            "enable": False,
            "type": "noip",
            "interface": "opt1",
            "host": "me.ddns.net",
        },
        {"id": "", "type": "noip"},
    ]
}


def test_dyndns_entries_drop_credentials():
    """Entries keep identity fields only; host.domain for domain providers."""
    entries = nm.dyndns_entries(_DYNDNS_BODY)
    assert [e["hostname"] for e in entries] == ["@.example.com", "me.ddns.net"]
    assert entries[1]["enabled"] is False
    flat = repr(entries)
    assert "SECRET" not in flat and "USER" not in flat and "TOKEN" not in flat
    # pfSense builds the cache name with escapeshellarg around the host.
    assert (
        nm.dyndns_cache_file(entries[0])
        == "/conf/dyndns_wancloudflare'@.example.com'0.cache"
    )
    assert nm.parse_dyndns_cache("203.0.113.7|1793001661\n") == (
        "203.0.113.7",
        1793001661,
    )
    assert nm.parse_dyndns_cache("") == (None, None)
    assert nm.parse_dyndns_cache("2001:db8::1|bad") == ("2001:db8::1", None)


async def test_get_dyndns_reads_cache_files():
    """One shell call reads every entry's caches; no shell still lists entries."""
    from unittest.mock import AsyncMock  # noqa: PLC0415

    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        NetgateClient,
        PfSensePrivilegeError,
    )

    client = NetgateClient(
        "https://pf.example:8443", object(), username="u", password="p"
    )
    client._get = AsyncMock(return_value=_DYNDNS_BODY)
    client.exec_command = AsyncMock(
        return_value="0\t203.0.113.7|1793001661\t2001:db8::1|1784567585\n1\t\t\n"
    )
    first, second = await client.get_dyndns()
    command = client.exec_command.await_args.args[0]
    assert "'/conf/dyndns_wancloudflare'\\''@.example.com'\\''0.cache'" in command
    assert "0_v6.cache" in command
    assert (first["ip"], first["ipv6"], first["last_update"]) == (
        "203.0.113.7",
        "2001:db8::1",
        1793001661,
    )
    assert first["cache_readable"] is True
    assert second["ip"] is None and second["last_update"] is None
    # Cached for 5 minutes.
    await client.get_dyndns()
    assert client._get.await_count == 1

    client._dyndns = None
    client.exec_command = AsyncMock(side_effect=PfSensePrivilegeError("no shell"))
    entries = await client.get_dyndns()
    assert len(entries) == 2
    assert entries[0]["ip"] is None and entries[0]["cache_readable"] is False


def test_ntp_status():
    """The selected peer gives offset/stratum; the pool placeholder is skipped."""
    body = {
        "enabled": True,
        "servers": [
            {
                "status": "Pool Placeholder",
                "server": "2.pfsense.pool.ntp.org",
                "refid": ".POOL.",
                "stratum": "16",
            },
            {
                "status": "Candidate",
                "server": "192.0.2.10",
                "refid": "x",
                "stratum": "2",
                "offset": "+0.838",
            },
            {
                "status": "Active Peer",
                "server": "192.0.2.20",
                "refid": "17.253.4.37",
                "stratum": "2",
                "offset": "+3.704",
                "delay": "29.716",
                "jitter": "1.009",
                "reach": "377",
            },
        ],
    }
    ntp = nm.ntp_status(body)
    assert ntp["synchronized"] is True
    assert (ntp["offset_ms"], ntp["stratum"]) == (3.704, 2)
    assert ntp["peer"]["server"] == "192.0.2.20"
    assert ntp["peer"]["delay_ms"] == 29.716
    assert [p["server"] for p in ntp["peers"]] == ["192.0.2.10", "192.0.2.20"]

    unsynced = nm.ntp_status({"enabled": True, "servers": body["servers"][:2]})
    assert unsynced["synchronized"] is False
    assert unsynced["offset_ms"] is None and unsynced["peer"] is None
    assert nm.ntp_status(None) == {
        "enabled": False,
        "synchronized": False,
        "peer": None,
        "offset_ms": None,
        "stratum": None,
        "peers": [],
    }


def test_certificates_keep_safe_fields_only():
    """In-use or server certs only; keys, CSRs and bodies are never copied."""
    body = {
        "certs": [
            {
                "refid": "a1",
                "descr": "GUI",
                "type": "server",
                "inuse": "",
                "ends": "2027-01-18 09:17:33 +0000 UTC",
                "starts": "2026-10-20 09:17:34 +0000 UTC",
                "prv": "SECRET",
                "crt": "BODY",
                "csr": "CSR",
                "can_renew": True,
            },
            {
                "refid": "b2",
                "descr": "vpn user",
                "type": "user",
                "inuse": "",
                "ends": "2027-01-01 00:00:00 +0000 UTC",
            },
            {
                "refid": "c3",
                "descr": "DNS",
                "type": "client",
                "inuse": "DNS Resolver",
                "ends": "2027-01-30 10:01:00 +0000 UTC",
            },
            {"refid": "d4", "descr": "bad", "type": "server", "ends": "not a date"},
        ]
    }
    certs = nm.certificates(body)
    assert [c["refid"] for c in certs] == ["a1", "c3"]
    assert certs[0]["expires"] == "2027-01-18T09:17:33+00:00"
    assert certs[1]["in_use"] == "DNS Resolver"
    flat = repr(certs)
    assert "SECRET" not in flat and "BODY" not in flat and "CSR" not in flat


def test_boot_environments():
    """Newest first; times, sizes and the '-' description normalised."""
    body = {
        "envs": {
            "a": {
                "name": "a",
                "version": "26.03.1",
                "creation": "1780523395",
                "used": "1003520",
                "active": False,
                "nextboot": False,
                "descr": "-",
                "protect": True,
            },
            "b": {
                "name": "b",
                "version": "26.07",
                "creation": "1786803606",
                "used": "2296274944",
                "active": True,
                "nextboot": True,
                "descr": "before 26.07",
                "lastbooted_nice": "2026-08-26 08:14",
            },
            "c": {"creation": "bad", "used": ""},
        }
    }
    envs = nm.boot_environments(body)
    assert [e["name"] for e in envs] == ["b", "a", "c"]
    assert envs[0]["created"] == "2026-08-15T14:20:06+00:00"
    assert (envs[0]["active"], envs[0]["next_boot"], envs[0]["used_bytes"]) == (
        True,
        True,
        2296274944,
    )
    assert envs[0]["description"] == "before 26.07"
    assert envs[1]["description"] is None and envs[1]["protected"] is True
    assert envs[2]["created"] is None and envs[2]["used_bytes"] is None
    assert nm.boot_environments({}) == []


async def test_create_boot_environment_posts_quick_and_drops_cache():
    """The snapshot is POST /system/bootenv/quick, and the list is re-read after."""
    from unittest.mock import AsyncMock  # noqa: PLC0415

    from custom_components.pfsense_rest.pypfsense import NetgateClient  # noqa: PLC0415

    client = NetgateClient(
        "https://pf.example:8443", object(), username="u", password="p"
    )
    client._get = AsyncMock(return_value={"envs": {}})
    client._request = AsyncMock(return_value={"name": "quick-20261117165509"})
    await client.get_boot_environments()
    await client.get_boot_environments()
    assert client._get.await_count == 1
    assert await client.create_boot_environment() == "quick-20261117165509"
    client._request.assert_awaited_once_with(
        "POST", "/system/bootenv/quick", payload={}
    )
    await client.get_boot_environments()
    assert client._get.await_count == 2


_RESOLVER = {
    "speed": [
        {
            "server": "1.1.1.1@853",
            "zone": ".",
            "ping": 35,
            "var": 23,
            "rtt": 127,
            "rto": 127,
            "timeout_a": 1,
            "timeout_aaaa": 2,
            "timeout_other": 0,
            "expired": False,
        },
        {"server": "", "rtt": 1},
    ],
    "stats": [
        {
            "server": "1.1.1.1@853",
            "lame_dnssec": 1,
            "lame_rec": 0,
            "lame_a": 2,
            "lame_other": 0,
        }
    ],
}
_SCHEDULES = {
    "schedules": [
        {
            "name": "6a_10p_Daylight",
            "descr": "",
            "timerange": [
                {
                    "position": "1,2,3,4,5,6,7",
                    "month": "",
                    "day": "",
                    "hour": "06:00-22:00",
                    "rangedescr": "6a to 10p",
                }
            ],
        },
        {
            "name": "Overnight_22_6",
            "timerange": [
                {"position": "1,2,3,4,5,6,7", "hour": "22:00-23:59"},
                {"position": "1,2,3,4,5,6,7", "hour": "00:00-06:00"},
            ],
        },
        {
            "name": "Weekdays",
            "timerange": [{"position": "1,2,3,4,5", "hour": "09:00-17:00"}],
        },
        {
            "name": "Holidays",
            "timerange": [{"month": "12,1", "day": "25,1", "hour": "0:00-23:59"}],
        },
        {"name": "Broken", "timerange": [{"position": "1", "hour": "nonsense"}]},
        {"descr": "no name"},
    ]
}


def test_dns_resolver_status():
    """Speed and stats merge by server; address and port split."""
    (row,) = nm.dns_resolver_status(_RESOLVER)
    assert (row["address"], row["port"], row["rtt_ms"], row["ping_ms"]) == (
        "1.1.1.1",
        853,
        127.0,
        35.0,
    )
    assert (row["timeouts"], row["timeouts_aaaa"], row["lame"]) == (3, 2, 3)
    assert nm.dns_resolver_status({}) == []


def test_schedules_and_activity():
    """Weekly ranges, the overnight split, dates; end minute included."""
    from datetime import datetime  # noqa: PLC0415

    by_name = {s["name"]: s for s in nm.schedules(_SCHEDULES)}
    assert set(by_name) == {
        "6a_10p_Daylight",
        "Overnight_22_6",
        "Weekdays",
        "Holidays",
        "Broken",
    }
    assert by_name["Broken"]["ranges"] == []
    assert by_name["Holidays"]["ranges"][0]["dates"] == [(12, 25), (1, 1)]

    def active(name, when):
        return nm.schedule_active(by_name[name], datetime.fromisoformat(when))

    # Tuesday 2026-11-17
    assert active("6a_10p_Daylight", "2026-11-17T06:00") is True
    assert active("6a_10p_Daylight", "2026-11-17T22:00") is True  # end minute included
    assert active("6a_10p_Daylight", "2026-11-17T22:01") is False
    assert active("6a_10p_Daylight", "2026-11-17T05:59") is False
    assert active("Overnight_22_6", "2026-11-17T23:59") is True
    assert active("Overnight_22_6", "2026-11-18T03:00") is True
    assert active("Overnight_22_6", "2026-11-17T12:00") is False
    assert active("Weekdays", "2026-11-17T10:00") is True
    assert active("Weekdays", "2026-11-21T10:00") is False  # Saturday
    assert active("Holidays", "2026-12-25T15:00") is True
    assert active("Holidays", "2027-01-01T00:00") is True
    assert active("Holidays", "2026-12-24T15:00") is False
    assert active("Broken", "2026-11-16T12:00") is False


def test_pf_table():
    """Count everything, keep the first 50 entries."""
    big = nm.pf_table(
        {
            "table_name": "bogons",
            "avail_action": "update",
            "last_update": "2026-11-02T07:26:38Z",
            "entries": [f"10.{i}.0.0/16" for i in range(60)] + ["", None],
        }
    )
    assert (big["count"], len(big["entries"]), big["truncated"]) == (60, 50, True)
    assert big["last_update"] == "2026-11-02T07:26:38Z" and big["action"] == "update"
    empty = nm.pf_table({"table_name": "sshguard", "last_update": "", "entries": []})
    assert empty == {
        "name": "sshguard",
        "count": 0,
        "entries": [],
        "truncated": False,
        "last_update": None,
        "action": None,
    }
    assert nm.pf_table({}) is None


# ------------------------------------------------ shell CPU/temperature fallback

CP1 = "384781982 1154145 113670849 780156 674232843"
CP2 = "384782110 1154145 113670849 780156 674233223"  # +128 user, +380 idle
TEMPS = (
    "dev.cpu.3.temperature: 48.0C\n"
    "dev.cpu.2.temperature: 48.0C\n"
    "dev.cpu.1.temperature: 49.0C\n"
    "dev.cpu.0.temperature: 51.5C\n"
)


def test_parse_cp_time_takes_only_five_counter_lines() -> None:
    """Only lines of exactly five integers count; anything else is skipped."""
    text = f"{CP1}\nhw.ncpu: 4\n{CP2}\n"
    assert nm.parse_cp_time(text) == [
        [384781982, 1154145, 113670849, 780156, 674232843],
        [384782110, 1154145, 113670849, 780156, 674233223],
    ]
    assert nm.parse_cp_time("") == []
    assert nm.parse_cp_time(None) == []  # type: ignore[arg-type]


def test_cpu_from_ticks() -> None:
    """Percent per state between two samples; None when they are unusable."""
    before, after = nm.parse_cp_time(f"{CP1}\n{CP2}")
    assert nm.cpu_from_ticks(before, after) == {
        "user": 25.2,
        "nice": 0.0,
        "system": 0.0,
        "interrupt": 0.0,
    }
    assert nm.cpu_from_ticks(before, before) is None  # counters did not move
    assert nm.cpu_from_ticks(after, before) is None  # went backwards (reboot)


def test_parse_cpu_temps() -> None:
    """Per-core lines only; the board sensor is ignored."""
    assert nm.parse_cpu_temps(TEMPS) == {
        "cpu_3": 48.0,
        "cpu_2": 48.0,
        "cpu_1": 49.0,
        "cpu_0": 51.5,
    }
    assert nm.parse_cpu_temps("hw.acpi.thermal.tz0.temperature: 26.9C") == {}
    assert nm.parse_cpu_temps("") == {}


def _shell_reply(text: str) -> dict:
    return {"response": base64.b64encode(text.encode()).decode()}


def _mock_telemetry(m, shell_payload=None, shell_status=200) -> None:
    """Telemetry reads with empty monitoring datasets, as on the live box."""
    m.post(f"{API}/login", payload={"token": _jwt()})
    m.get(f"{API}/system/status", payload={"status": STATUS}, repeat=True)
    m.get(f"{API}/system/interfaces/status", payload=INTERFACES, repeat=True)
    m.get(f"{API}/system/gateways/status", payload=GATEWAYS, repeat=True)
    m.get(f"{API}/system/gateways", status=403, payload={"errmsg": "x"}, repeat=True)
    m.get(f"{API}/vpn/openvpn/status", status=500, payload={"errmsg": "x"}, repeat=True)
    m.get(f"{API}/controller/stats", status=403, payload={"errmsg": "x"}, repeat=True)
    m.post(
        f"{API}/system/monitoring",
        payload={"dataseries": ["user", "cpu_0"], "data": [",,", ",,"]},
        repeat=True,
    )
    if shell_payload is not None:
        m.post(
            f"{API}/diag/cmd/shell",
            status=shell_status,
            payload=shell_payload,
            repeat=True,
        )


async def test_telemetry_falls_back_to_shell_for_cpu_and_temperature(client) -> None:
    """Empty monitoring datasets: CPU from two cp_time samples, temp from sysctl."""
    with aioresponses() as m:
        _mock_telemetry(m, _shell_reply(f"{CP1}\n{CP2}\n{TEMPS}"))
        t = await client.get_telemetry()
        assert t["cpu"]["used_percent"] == 25.2
        assert t["system"]["temp"] == 51.5  # hottest core
        # The first call took two samples, so it sleeps a second in the shell.
        body = next(
            call.kwargs["json"]
            for key, calls in m.requests.items()
            if key[0] == "POST" and key[1].path.endswith("/diag/cmd/shell")
            for call in calls
        )
        command = base64.b64decode(body["cmd"]).decode()
        assert command.count("kern.cp_time") == 2
        assert "sleep 1" in command


async def test_shell_fallback_reuses_previous_sample(client) -> None:
    """Later polls take one sample and diff it against the stored one."""
    with aioresponses() as m:
        _mock_telemetry(m, _shell_reply(f"{CP1}\n{CP2}\n{TEMPS}"))
        await client.get_telemetry()
    later = "384782238 1154145 113670849 780156 674233603"  # +128 user, +380 idle
    with aioresponses() as m:
        _mock_telemetry(m, _shell_reply(f"{later}\n{TEMPS}"))
        t = await client.get_telemetry()
        sent = [
            call.kwargs["json"]
            for key, calls in m.requests.items()
            if key[0] == "POST" and key[1].path.endswith("/diag/cmd/shell")
            for call in calls
        ]
    assert t["cpu"]["used_percent"] == 25.2
    command = base64.b64decode(sent[0]["cmd"]).decode()
    assert command.count("kern.cp_time") == 1
    assert "sleep" not in command


async def test_shell_fallback_counter_reset_gives_no_cpu(client) -> None:
    """After a reboot the counters restart; that poll has no CPU value."""
    with aioresponses() as m:
        _mock_telemetry(m, _shell_reply(f"{CP1}\n{CP2}\n{TEMPS}"))
        await client.get_telemetry()
    with aioresponses() as m:
        _mock_telemetry(m, _shell_reply(f"100 0 50 5 900\n{TEMPS}"))
        t = await client.get_telemetry()
    assert t["cpu"]["used_percent"] is None
    assert t["system"]["temp"] == 51.5


async def test_shell_fallback_unavailable_leaves_values_empty(client) -> None:
    """No shell privilege: the sensors stay unavailable, the poll still works."""
    with aioresponses() as m:
        _mock_telemetry(m, {"errmsg": "forbidden"}, shell_status=403)
        t = await client.get_telemetry()
    assert t["cpu"]["used_percent"] is None
    assert t["system"]["temp"] is None
    assert t["interfaces"]["wan"]["inbytes"] == 1000


async def test_shell_fallback_not_used_when_monitoring_has_data(client) -> None:
    """The monitoring datasets win; no shell call when they have CPU and temps."""
    with aioresponses() as m:
        m.post(f"{API}/login", payload={"token": _jwt()})
        m.get(f"{API}/system/status", payload={"status": STATUS}, repeat=True)
        m.get(f"{API}/system/interfaces/status", payload=INTERFACES, repeat=True)
        m.get(f"{API}/system/gateways/status", payload=GATEWAYS, repeat=True)
        m.get(f"{API}/system/gateways", status=403, payload={"errmsg": "x"})
        m.get(f"{API}/vpn/openvpn/status", status=500, payload={"errmsg": "x"})
        m.get(f"{API}/controller/stats", status=403, payload={"errmsg": "x"})
        m.post(
            f"{API}/system/monitoring",
            payload={"dataseries": ["user", "cpu_0"], "data": ["7.5,", "44,"]},
            repeat=True,
        )
        t = await client.get_telemetry()
        shell_calls = [
            key for key in m.requests if key[1].path.endswith("/diag/cmd/shell")
        ]
    assert not shell_calls
    assert t["cpu"]["used_percent"] == 7.5
    assert t["system"]["temp"] == 44.0
