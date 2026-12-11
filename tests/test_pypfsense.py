"""Unit tests for the async pfSense REST API v2 client."""

import base64
import re

import aiohttp
from aioresponses import aioresponses
import pytest

from custom_components.pfsense_rest.pypfsense import (
    Client,
    PfSenseAPIError,
    PfSenseAuthError,
    PfSenseNotFoundError,
    PfSensePrivilegeError,
    _build_telemetry,
    dict_get,
)

BASE = "https://pf.example:8444"
API = f"{BASE}/api/v2"


def _envelope(data, code=200, status="ok", response_id="SUCCESS", message=""):
    return {
        "code": code,
        "status": status,
        "response_id": response_id,
        "message": message,
        "data": data,
    }


@pytest.fixture
async def client():
    """An api-key client bound to a real aiohttp session."""
    async with aiohttp.ClientSession() as session:
        yield Client(
            BASE,
            session,
            auth_method="api_key",
            api_key="test-key",
            verify_ssl=False,
        )


def test_dict_get():
    """Test dict get."""
    data = {"a": {"b": [{"c": 1}]}, "n": {2: "x"}}
    assert dict_get(data, "a.b.0.c") == 1
    assert dict_get(data, "n.2") == "x"
    assert dict_get(data, "a.missing", "d") == "d"
    assert dict_get(data, "a.b.9.c") is None


def test_base_url_strips_path():
    """Test base url strips path."""
    c = Client(
        "https://pf.example:8444/ui/", object(), auth_method="api_key", api_key="k"
    )
    assert c._base == "https://pf.example:8444/api/v2"


def test_missing_credentials_raise():
    """A method without its credentials fails fast."""
    with pytest.raises(PfSenseAuthError):
        Client(BASE, object(), auth_method="api_key")
    with pytest.raises(PfSenseAuthError):
        Client(BASE, object(), auth_method="basic", username="u")
    with pytest.raises(PfSenseAuthError):
        Client(BASE, object(), auth_method="jwt", password="p")


async def test_request_unwraps_data(client):
    """Test request unwraps data."""
    with aioresponses() as m:
        m.get(
            f"{API}/system/hostname",
            payload=_envelope({"hostname": "pf", "domain": "lan"}),
        )
        assert await client._get("/system/hostname") == {
            "hostname": "pf",
            "domain": "lan",
        }


@pytest.mark.parametrize(
    ("code", "exc"),
    [
        (401, PfSenseAuthError),
        (403, PfSensePrivilegeError),
        (404, PfSenseNotFoundError),
        (500, PfSenseAPIError),
    ],
)
async def test_error_codes_map_to_exceptions(client, code, exc):
    """Test error codes map to exceptions."""
    with aioresponses() as m:
        m.get(
            f"{API}/system/hostname",
            status=code,
            payload=_envelope(
                [], code=code, status="err", response_id="X", message="nope"
            ),
        )
        with pytest.raises(exc):
            await client._get("/system/hostname")


def _last(m, method):
    for (mthd, _url), reqs in m.requests.items():
        if mthd == method.upper():
            return reqs[-1]
    raise AssertionError(f"no {method} request recorded")


_BASIC_UP = "Basic " + base64.b64encode(b"u:p").decode()


async def test_basic_auth_sends_authorization_header():
    """HTTP Basic auth adds an ``Authorization: Basic`` header to every request."""
    async with aiohttp.ClientSession() as session:
        c = Client(BASE, session, auth_method="basic", username="u", password="p")
        with aioresponses() as m:
            m.get(f"{API}/system/dns", payload=_envelope({"dnsserver": []}))
            await c.get_dns_servers()
            assert _last(m, "GET").kwargs["headers"]["Authorization"] == _BASIC_UP


async def test_jwt_mints_then_authorizes_with_bearer():
    """JWT auth mints a token once (with Basic), then sends it as a Bearer."""
    async with aiohttp.ClientSession() as session:
        c = Client(BASE, session, auth_method="jwt", username="u", password="p")
        with aioresponses() as m:
            m.post(f"{API}/auth/jwt", payload=_envelope({"token": "tok-1"}))
            m.get(f"{API}/system/dns", payload=_envelope({"dnsserver": []}))
            await c.get_dns_servers()

            assert _last(m, "POST").kwargs["headers"]["Authorization"] == _BASIC_UP
            assert _last(m, "GET").kwargs["headers"]["Authorization"] == "Bearer tok-1"


async def test_jwt_refreshes_on_401():
    """An expired JWT (401) is re-minted and the call retried once."""
    async with aiohttp.ClientSession() as session:
        c = Client(BASE, session, auth_method="jwt", username="u", password="p")
        with aioresponses() as m:
            m.post(f"{API}/auth/jwt", payload=_envelope({"token": "tok-1"}))
            m.get(
                f"{API}/system/dns",
                status=401,
                payload=_envelope([], code=401, message="expired"),
            )
            m.post(f"{API}/auth/jwt", payload=_envelope({"token": "tok-2"}))
            m.get(f"{API}/system/dns", payload=_envelope({"dnsserver": ["1.1.1.1"]}))

            assert await c.get_dns_servers() == ["1.1.1.1"]
            assert _last(m, "GET").kwargs["headers"]["Authorization"] == "Bearer tok-2"


async def test_get_system_info_merges_endpoints(client):
    """Test get system info merges endpoints."""
    with aioresponses() as m:
        m.get(
            f"{API}/status/system",
            payload=_envelope(
                {"platform": "Netgate 6100", "serial": "123", "netgate_id": "abc"}
            ),
        )
        m.get(
            f"{API}/system/hostname",
            payload=_envelope({"hostname": "pf", "domain": "lan"}),
        )
        info = await client.get_system_info()
    assert info == {
        "hostname": "pf",
        "domain": "lan",
        "serial": "123",
        "netgate_device_id": "abc",
        "platform": "Netgate 6100",
    }


async def test_carp_status_reduces_to_bool(client):
    """Test carp status reduces to bool."""
    with aioresponses() as m:
        m.get(
            f"{API}/status/carp",
            payload=_envelope({"enable": True, "maintenance_mode": False}),
        )
        assert await client.get_carp_status() is True
    with aioresponses() as m:
        m.get(
            f"{API}/status/carp",
            payload=_envelope({"enable": True, "maintenance_mode": True}),
        )
        assert await client.get_carp_status() is False


def _patch_body(m):
    return next(
        r
        for (method, url), reqs in m.requests.items()
        for r in reqs
        if method == "PATCH"
    ).kwargs["json"]


async def test_disable_filter_rule_patches_then_applies(client):
    """Test disable filter rule patches then applies."""
    rules = [
        {"id": 4, "tracker": 111, "disabled": False, "descr": "r"},
        {
            "id": 5,
            "tracker": 222,
            "disabled": False,
            "descr": "r2",
            "statetype": "keep state",
        },
    ]
    with aioresponses() as m:
        m.get(f"{API}/firewall/rules", payload=_envelope(rules))
        m.patch(f"{API}/firewall/rule", payload=_envelope({"id": 5, "disabled": True}))
        m.post(f"{API}/firewall/apply", payload=_envelope({"applied": True}))
        await client.disable_filter_rule_by_tracker(222)
        assert _patch_body(m) == {"id": 5, "disabled": True}


async def test_disable_filter_rule_backfills_empty_statetype(client):
    """Test disable filter rule backfills empty statetype."""
    # pfSense's GUI writes ``<statetype></statetype>``; a bare disabled PATCH then
    # fails FIELD_EMPTY_NOT_ALLOWED, so the client re-sends the default.
    rules = [{"id": 5, "tracker": 222, "disabled": False, "statetype": ""}]
    with aioresponses() as m:
        m.get(f"{API}/firewall/rules", payload=_envelope(rules))
        m.patch(f"{API}/firewall/rule", payload=_envelope({"id": 5, "disabled": True}))
        m.post(f"{API}/firewall/apply", payload=_envelope({"applied": True}))
        await client.disable_filter_rule_by_tracker(222)
        assert _patch_body(m) == {
            "id": 5,
            "disabled": True,
            "statetype": "keep state",
        }


async def test_kill_states_for_rule_resolves_alias_to_prefix(client):
    """Test kill states for rule resolves alias to prefix."""
    rule = {"source": "kids", "destination": "any"}
    aliases = [{"name": "kids", "type": "network", "address": ["10.0.10.0/24"]}]
    with aioresponses() as m:
        m.get(f"{API}/firewall/aliases", payload=_envelope(aliases))
        m.delete(
            re.compile(rf"{re.escape(API)}/firewall/states.*"),
            payload=_envelope([]),
            repeat=True,
        )
        await client.kill_states_for_rule(rule)
        deletes = [
            str(url)
            for (method, url), reqs in m.requests.items()
            if method == "DELETE"
            for _ in reqs
        ]
    assert any("source__startswith=10.0.10." in u for u in deletes)
    assert any("destination__startswith=10.0.10." in u for u in deletes)


async def test_kill_states_for_rule_skips_unresolvable_endpoints(client):
    """Test kill states for rule skips unresolvable endpoints."""
    # ``any`` / ``(self)`` / a /25 network have no usable prefix -> no request.
    rule = {"source": "any", "destination": "(self)"}
    with aioresponses() as m:
        await client.kill_states_for_rule(rule)
        assert m.requests == {}


async def test_build_telemetry_shape():
    """Test build telemetry shape."""
    system = {
        "cpu_usage": 12.5,
        "cpu_count": 4,
        "mem_usage": 20,
        "swap_usage": None,
        "cpu_load_avg": [0.1, 0.2, 0.3],
        "temp_c": 50,
        "uptime": "1 Day",
    }
    interfaces = [
        {"name": "wan", "descr": "WAN", "ipaddr": "1.2.3.4", "inbytes": 10},
        {"name": "lan", "descr": "LAN", "inbytes": 5},
    ]
    gateways = [{"name": "WAN_DHCP", "delay": 1.2, "status": "online"}]
    ovpn = [{"vpnid": 1, "name": "S", "conns": [{"bytes_recv": 100, "bytes_sent": 50}]}]
    t = _build_telemetry(system, interfaces, gateways, ovpn)
    assert t["wan_ip"] == "1.2.3.4"
    assert t["cpu"]["used_percent"] == 12.5
    assert t["system"]["load_average"]["five_minute"] == 0.2
    assert t["interfaces"]["lan"]["ifname"] == "lan"
    assert t["gateways"]["WAN_DHCP"]["status"] == "online"
    assert t["openvpn"]["servers"]["1"]["connected_client_count"] == 1
    assert t["openvpn"]["servers"]["1"]["total_bytes_recv"] == 100


async def test_pfrest_firmware_upgrade_is_unsupported() -> None:
    """The REST API package backend cannot upgrade the base system."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    client = PfRestClient("https://pf.example:8444", object(), api_key="k")
    with pytest.raises(PfSenseUnsupportedError):
        await client.start_firmware_update()


async def test_pfrest_packages_are_unsupported() -> None:
    """Pfrest cannot report or upgrade packages."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    client = PfRestClient("https://pf.example:8444", object(), api_key="k")
    with pytest.raises(PfSenseUnsupportedError):
        await client.get_installed_packages()
    with pytest.raises(PfSenseUnsupportedError):
        await client.install_package_update("acme")


async def test_pfrest_certificates_are_unsupported() -> None:
    """Pfrest reports certificate expiry as unsupported."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    with pytest.raises(PfSenseUnsupportedError):
        await PfRestClient(
            "https://pf.example:8444", object(), api_key="k"
        ).get_certificates()


_PFCTL_SI = """Status: Enabled for 83 days 08:14:58           Debug: Urgent

State Table                          Total             Rate
  current entries                     2126
  searches                     17661891614         2452.7/s
Source Tracking Table
  current entries                        9
"""
_PFCTL_SM = "states        hard limit   805000\nsrc-nodes     hard limit   805000\n"


def test_parse_pf_states() -> None:
    """The state table's count (not source tracking's) and the hard limit."""
    from custom_components.pfsense_rest.pypfsense.util import (  # noqa: PLC0415
        parse_pf_states,
    )

    assert parse_pf_states(_PFCTL_SI, _PFCTL_SM) == {
        "current": 2126,
        "limit": 805000,
        "used_percent": 0.26,
    }
    # pfrest's grep'd command output: both lines in one string.
    grep_out = "  current entries   1950  \nstates        hard limit   805000\n"
    assert parse_pf_states(grep_out)["limit"] == 805000
    assert parse_pf_states("  current entries 5\n") == {
        "current": 5,
        "limit": None,
        "used_percent": None,
    }
    with pytest.raises(ValueError):
        parse_pf_states("pfctl: permission denied")


async def test_state_table_on_both_backends() -> None:
    """Netgate decodes pfinfo and adds dataset extras; pfrest shells pfctl."""


def test_parse_notices() -> None:
    """Notices JSON is parsed; anything else is a ValueError."""
    from custom_components.pfsense_rest.pypfsense.util import (  # noqa: PLC0415
        NOTICES_COMMAND,
        parse_notices,
    )

    assert NOTICES_COMMAND.startswith("php -r '")
    out = '{"count":2,"latest":[{"id":1,"category":"c","priority":1,"notice":"n"}]}\n'
    assert parse_notices(out) == {
        "count": 2,
        "latest": [{"id": 1, "category": "c", "priority": 1, "notice": "n"}],
    }
    # Leading noise (PHP warnings) before the JSON is tolerated.
    assert parse_notices('PHP Warning: x\n{"count":0,"latest":[]}')["count"] == 0
    for bad in ("", "php: not found", '{"latest": []}', "[1]"):
        with pytest.raises(ValueError):
            parse_notices(bad)


async def test_notices_errors_become_unsupported() -> None:
    """No shell privilege or no PHP reports unsupported, not a repair."""
    from unittest.mock import AsyncMock  # noqa: PLC0415

    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        NetgateClient,
        PfRestClient,
        PfSensePrivilegeError,
        PfSenseUnsupportedError,
    )

    netgate = NetgateClient(
        "https://pf.example:8443", object(), username="u", password="p"
    )
    b64 = lambda t: base64.b64encode(t.encode()).decode()  # noqa: E731
    netgate._get = AsyncMock(
        return_value={"pfinfo": {"info": b64(_PFCTL_SI), "memory": b64(_PFCTL_SM)}}
    )
    netgate._monitoring = AsyncMock(
        return_value={"pfstates": 1561.0, "pfnat": 373.6, "srcip": 8.0, "dstip": 200.5}
    )
    table = await netgate.get_state_table()
    assert (table["current"], table["limit"]) == (2126, 805000)
    assert (table["nat_states"], table["source_ips"], table["destination_ips"]) == (
        373.6,
        8.0,
        200.5,
    )

    pfrest = PfRestClient("https://pf.example:8444", object(), api_key="k")
    pfrest.exec_command = AsyncMock(
        return_value="  current entries 1950\nstates        hard limit   805000\n"
    )
    assert (await pfrest.get_state_table())["current"] == 1950
    pfrest.exec_command = AsyncMock(side_effect=PfSensePrivilegeError("403"))
    with pytest.raises(PfSenseUnsupportedError):
        await pfrest.get_state_table()
    for client in (
        NetgateClient("https://pf.example:8443", object(), username="u", password="p"),
        PfRestClient("https://pf.example:8444", object(), api_key="k"),
    ):
        client.exec_command = AsyncMock(side_effect=PfSensePrivilegeError("403"))
        with pytest.raises(PfSenseUnsupportedError):
            await client.get_notices()
        client.exec_command = AsyncMock(return_value="sh: php: not found")
        with pytest.raises(PfSenseUnsupportedError):
            await client.get_notices()
        client.exec_command = AsyncMock(return_value='{"count": 3, "latest": []}')
        assert (await client.get_notices())["count"] == 3


async def test_pfrest_dyndns_is_unsupported() -> None:
    """Pfrest reports dynamic DNS as unsupported."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    with pytest.raises(PfSenseUnsupportedError):
        await PfRestClient(
            "https://pf.example:8444", object(), api_key="k"
        ).get_dyndns()


async def test_pfrest_ntp_is_unsupported() -> None:
    """Pfrest reports NTP status as unsupported."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    with pytest.raises(PfSenseUnsupportedError):
        await PfRestClient(
            "https://pf.example:8444", object(), api_key="k"
        ).get_ntp_status()


async def test_netgate_state_table_bad_pfinfo() -> None:
    """Unparseable pfinfo raises PfSenseAPIError (not a TypeError)."""
    from unittest.mock import AsyncMock  # noqa: PLC0415

    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        NetgateClient,
        PfSenseAPIError,
    )

    netgate = NetgateClient(
        "https://pf.example:8443", object(), username="u", password="p"
    )
    netgate._get = AsyncMock(
        return_value={"pfinfo": {"info": "bm90aGluZw==", "memory": ""}}
    )
    netgate._monitoring = AsyncMock(return_value={})
    with pytest.raises(PfSenseAPIError, match="unexpected pfinfo"):
        await netgate.get_state_table()


async def test_pfrest_resolver_and_schedules_unsupported() -> None:
    """Pfrest reports both as unsupported."""
    from custom_components.pfsense_rest.pypfsense import (  # noqa: PLC0415
        PfRestClient,
        PfSenseUnsupportedError,
    )

    client = PfRestClient("https://pf.example:8444", object(), api_key="k")
    for call in (client.get_dns_resolver_status, client.get_schedules):
        with pytest.raises(PfSenseUnsupportedError):
            await call()
