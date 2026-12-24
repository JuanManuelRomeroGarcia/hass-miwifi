"""Discovery through unauthenticated topology responses and HA config flows."""

import json
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import load_fixture

from custom_components.miwifi.const import DOMAIN
from custom_components.miwifi.discovery import MAX_DEVICES, async_start_discovery


@pytest.fixture(autouse=True)
def names(hass: HomeAssistant):
    """Resolve names without a DNS server; miwifi.com is the router by default."""
    table = {"miwifi.com": ["192.168.31.1"]}

    async def getaddrinfo(host, port, **kwargs):
        if table.get(host) == []:
            raise OSError("unknown host")
        return [(2, 1, 6, "", (address, 0)) for address in table.get(host, [host])]

    with patch.object(hass.loop, "getaddrinfo", AsyncMock(side_effect=getaddrinfo)):
        yield table


async def discover(hass: HomeAssistant, answer) -> tuple[list[str], set[str]]:
    """Run one discovery and return the requested URLs and the offered routers."""
    urls = []

    def handler(request):
        urls.append(str(request.url))
        return answer(request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    with patch("custom_components.miwifi.discovery.get_async_client", return_value=client):
        async_start_discovery(hass)
        await hass.async_block_till_done()
    await client.aclose()
    flows = hass.config_entries.flow.async_progress()
    return urls, {flow["context"]["unique_id"] for flow in flows}


def topology(ip, *leafs):
    """Return a topology answer with the given node addresses."""
    return {"code": 0, "graph": {"ip": ip, "leafs": [{"ip": leaf, "hardware": "RA67"} for leaf in leafs]}}


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("topo_graph_data.json", {"192.168.31.1", "192.168.31.62"}),
        ("topo_graph_sub_leaf_data.json", {"192.168.31.1", "192.168.31.62", "192.168.31.162"}),
    ],
)
async def test_discovery(hass: HomeAssistant, fixture, expected):
    """Starting discovery twice still creates one flow per topology node."""
    graph = json.loads(load_fixture(fixture))
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=graph))
    )
    with patch("custom_components.miwifi.discovery.get_async_client", return_value=client):
        async_start_discovery(hass)
        async_start_discovery(hass)
        await hass.async_block_till_done()
    await client.aclose()
    flows = hass.config_entries.flow.async_progress()
    assert {flow["context"]["unique_id"] for flow in flows} == expected
    for flow in flows:
        assert flow["handler"] == DOMAIN
        assert flow["step_id"] == "discovery_confirm"
        assert flow["context"]["source"] == "integration_discovery"


async def test_discovery_error(hass: HomeAssistant):
    """Unreachable HTTP and HTTPS endpoints produce no config flows."""
    requests = []

    def unreachable(request):
        requests.append(request)
        raise httpx.ConnectError("offline", request=request)

    client = httpx.AsyncClient(transport=httpx.MockTransport(unreachable))
    with patch("custom_components.miwifi.discovery.get_async_client", return_value=client):
        async_start_discovery(hass)
        await hass.async_block_till_done()
    await client.aclose()
    assert len(requests) == 6
    assert not hass.config_entries.flow.async_progress()


async def test_discovery_invalid_device(hass: HomeAssistant):
    """A topology without a main IP does not create a partially valid flow."""
    graph = {"code": 0, "graph": {"leafs": []}}
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json=graph))
    )
    with patch("custom_components.miwifi.discovery.get_async_client", return_value=client):
        async_start_discovery(hass)
        await hass.async_block_till_done()
    await client.aclose()
    assert not hass.config_entries.flow.async_progress()


@pytest.mark.parametrize(
    "addresses", [["203.0.113.5"], ["192.168.31.1", "203.0.113.5"], ["127.0.0.1"], []]
)
async def test_a_name_outside_the_network_is_not_asked(hass, names, addresses):
    """Behind another DNS server miwifi.com is a public web site."""
    names["miwifi.com"] = addresses
    urls, offered = await discover(hass, lambda request: httpx.Response(200, json=topology("192.168.31.1")))
    assert offered == {"192.168.31.1"}
    assert urls == ["http://192.168.1.1/cgi-bin/luci/api/misystem/topo_graph"]


async def test_the_checked_address_is_the_one_asked(hass, names):
    """The name is not resolved a second time for the request."""
    names["miwifi.com"] = ["10.0.0.1"]
    urls, _ = await discover(hass, lambda request: httpx.Response(200, json=topology("10.0.0.1")))
    assert urls == ["http://10.0.0.1/cgi-bin/luci/api/misystem/topo_graph"]


async def test_redirects_are_not_followed(hass):
    urls, offered = await discover(
        hass, lambda request: httpx.Response(302, headers={"Location": "http://203.0.113.5/"})
    )
    assert not offered
    assert not any("203.0.113.5" in url for url in urls)


@pytest.mark.parametrize(
    "address", ["203.0.113.5", "8.8.8.8", "100.64.0.1", "172.32.0.1", "router.example/x", "127.0.0.1", "169.254.1.1", "0.0.0.0", "", None, 5]
)
async def test_only_local_addresses_are_offered(hass, address):
    _, offered = await discover(
        hass, lambda request: httpx.Response(200, json=topology("192.168.31.1", address, "192.168.31.2"))
    )
    assert offered == {"192.168.31.1", "192.168.31.2"}


async def test_a_main_outside_the_network_is_not_offered(hass):
    _, offered = await discover(hass, lambda request: httpx.Response(200, json=topology("8.8.8.8", "192.168.31.2")))
    assert not offered


async def test_the_number_of_offered_routers_is_limited(hass):
    leafs = [f"10.0.{index // 250}.{index % 250 + 1}" for index in range(500)]
    _, offered = await discover(hass, lambda request: httpx.Response(200, json=topology("192.168.31.1", *leafs)))
    assert len(offered) == MAX_DEVICES
