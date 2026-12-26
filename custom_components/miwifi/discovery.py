from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
import json
import socket
from typing import Any

from homeassistant import config_entries
from homeassistant.const import CONF_IP_ADDRESS
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.httpx_client import get_async_client
from httpx import AsyncClient

from .const import (
    CLIENT_ADDRESS,
    CLIENT_ADDRESS_IP,
    CLIENT_ADDRESS_DEFAULT,
    DEFAULT_CHECK_TIMEOUT,
    DISCOVERY,
    DISCOVERY_INTERVAL,
    DOMAIN,
)
from .exceptions import LuciConnectionError, LuciError
from .logger import _LOGGER


TOPO_PATH = "/cgi-bin/luci/api/misystem/topo_graph"

# Far more nodes than a mesh has; an answer with more is not a router's.
MAX_DEVICES = 32

# The entries looked at to find them, the invalid and repeated ones included.
MAX_LEAFS = 256

# The size of a topology answer. One that describes MAX_LEAFS nodes is smaller.
MAX_TOPOLOGY_BYTES = 1_000_000

# The private IPv4 ranges (RFC 1918). An address in them is not a public one,
# but it can belong to another subnet than Home Assistant's: a routed VLAN or a
# VPN, for example. Which one is not checked.
LOCAL_NETWORKS = tuple(
    IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def _local_address(value: Any) -> str | None:
    """Return a private (RFC 1918) IPv4 address, or None for anything else."""
    try:
        address = IPv4Address(str(value).strip())
    except ValueError:
        return None
    if not any(address in network for network in LOCAL_NETWORKS):
        return None
    return str(address)


async def _resolve_local(hass: HomeAssistant, host: str) -> str | None:
    """Resolve a well-known router name, only when its address is private.

    A Xiaomi router answers for miwifi.com on its own network. Behind another
    DNS server the same name is a public web site, which must not be asked for
    a topology, let alone believed. The address is returned, and not a yes, so
    that the request goes to the address that was checked.
    """
    try:
        found = await hass.loop.getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
        )
    except OSError:
        return None
    addresses = [_local_address(info[4][0]) for info in found]
    return addresses[0] if addresses and all(addresses) else None


async def _get_limited(client: AsyncClient, url: str) -> bytes:
    """Return the body of an answer, giving up once it is over the limit.

    The body is not asked compressed, nor accepted so: a small one could expand
    to any size.
    """
    async with client.stream(
        "GET",
        url,
        headers={"Accept-Encoding": "identity"},
        timeout=DEFAULT_CHECK_TIMEOUT,
        follow_redirects=False,
    ) as response:
        response.raise_for_status()
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise LuciError("compressed answer")
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > MAX_TOPOLOGY_BYTES:
                raise LuciError(f"answer over {MAX_TOPOLOGY_BYTES} bytes")
        return bytes(body)


async def _fetch_topo_graph_raw(client: AsyncClient, host: str) -> dict:
    """Fetch topo_graph without relying on LuciClient URL/protocol logic."""
    last_exc: Exception | None = None

    for scheme in ("http", "https"):
        url = f"{scheme}://{host}{TOPO_PATH}"
        try:
            _LOGGER.debug("[MiWiFi] Discovery trying topo_graph: %s", url)
            data = json.loads(await _get_limited(client, url))

            # Xiaomi suele devolver {"code":0, "graph":{...}} cuando OK
            if isinstance(data, dict) and data.get("code") == 0 and "graph" in data:
                _LOGGER.debug("[MiWiFi] Discovery topo_graph OK via %s", url)
                return data

            _LOGGER.debug("[MiWiFi] Discovery topo_graph not OK via %s -> %s", url, data)
        except Exception as e:
            last_exc = e
            _LOGGER.debug("[MiWiFi] Discovery topo_graph failed via %s: %s", url, e)

    raise LuciError(f"Discovery topo_graph failed for host={host}: {last_exc}")


@callback
def async_start_discovery(hass: HomeAssistant) -> None:
    data: dict = hass.data.setdefault(DOMAIN, {})
    if DISCOVERY in data:
        return

    data[DISCOVERY] = True

    async def _async_discovery(*_: Any) -> None:
        try:
            client = get_async_client(hass, False)
            devices = await async_discover_devices(hass, client)
            async_trigger_discovery(hass, devices)
        except Exception:
            _LOGGER.exception("[MiWiFi] Discovery task crashed")

    # usa el loop de HA, no asyncio.create_task “pelado”
    hass.async_create_task(_async_discovery())
    async_track_time_interval(
        hass, _async_discovery, DISCOVERY_INTERVAL, cancel_on_shutdown=True
    )


async def async_discover_devices(hass: HomeAssistant, client: AsyncClient) -> list[str]:
    response: dict = {}

    for host in (CLIENT_ADDRESS, CLIENT_ADDRESS_IP, CLIENT_ADDRESS_DEFAULT):
        if (address := await _resolve_local(hass, host)) is None:
            _LOGGER.debug("[MiWiFi] Discovery: %s has no private address, skipping", host)
            continue
        try:
            response = await _fetch_topo_graph_raw(client, address)
            break
        except LuciError:
            continue

    graph = response.get("graph") if isinstance(response, dict) else None
    main_ip = _local_address(graph.get("ip")) if isinstance(graph, dict) else None
    if main_ip is None:
        _LOGGER.debug("[MiWiFi] Discovery: topo_graph returned no private ip: %s", response)
        return []

    devices: list[str] = []

    # aquí mantenemos tu check (pero si falla por LuciError, tu lógica ya lo acepta)
    devices.append(main_ip)

    leafs = (graph or {}).get("leafs")
    if isinstance(leafs, list) and leafs:
        devices = prepare_leafs(devices, leafs)

    _LOGGER.debug("[MiWiFi] Discovery found devices: %s", devices)
    return devices


@callback
def async_trigger_discovery(hass: HomeAssistant, discovered_devices: list[str]) -> None:
    """Trigger config flows for discovered devices, skipping already configured."""
    for ip in discovered_devices:
        if _already_configured(hass, ip):
            _LOGGER.debug("[MiWiFi] Discovery: %s already configured, skipping", ip)
            continue

        hass.async_create_task(
            hass.config_entries.flow.async_init(
                DOMAIN,
                context={"source": config_entries.SOURCE_INTEGRATION_DISCOVERY},
                data={CONF_IP_ADDRESS: ip},
            )
        )


def prepare_leafs(devices: list[str], leafs: list) -> list[str]:
    """Add the nodes of a topology, each one followed by those below it."""
    end = object()
    levels = [iter(leafs)]
    seen = 0
    while levels and len(devices) < MAX_DEVICES:
        if (leaf := next(levels[-1], end)) is end:
            levels.pop()
            continue
        if seen >= MAX_LEAFS:
            _LOGGER.debug("[MiWiFi] Discovery: over %s topology entries, ignoring the rest", MAX_LEAFS)
            break
        seen += 1

        if not isinstance(leaf, dict) or not leaf.get("hardware"):
            continue
        leaf_ip = _local_address(leaf.get("ip"))
        if leaf_ip is None or leaf_ip in devices:
            continue
        devices.append(leaf_ip)

        sub = leaf.get("leafs")
        if isinstance(sub, list) and sub:
            levels.append(iter(sub))

    return devices


async def async_check_ip_address(client: AsyncClient, ip_address: str) -> bool:
    try:
        # Reutilizamos la misma llamada raw para validar rápido
        await _fetch_topo_graph_raw(client, ip_address)
    except LuciConnectionError:
        return False
    except LuciError:
        # Si “no es válido” por API, igual lo consideramos alcanzable (tu lógica original)
        return True

    return True


def _already_configured(hass: HomeAssistant, ip: str) -> bool:
    for e in hass.config_entries.async_entries(DOMAIN):
        if e.data.get(CONF_IP_ADDRESS) == ip:
            return True
    return False
