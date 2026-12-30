"""One persistent notification per confirmed network."""
import asyncio
from unittest.mock import Mock, patch

import pytest
from homeassistant.components import persistent_notification as pn
from homeassistant.const import CONF_IP_ADDRESS
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.storage import Store
from homeassistant.helpers import frame
from pytest_homeassistant_custom_component.common import async_test_home_assistant

from custom_components.miwifi.const import (
    ATTR_TRACKER_ENTRY_ID, ATTR_TRACKER_FIRST_SEEN, ATTR_TRACKER_IS_RESTORED,
    ATTR_TRACKER_MAC, CONF_IS_TRACK_DEVICES, DOMAIN,
)
from custom_components.miwifi.updater import DeviceAction, LuciUpdater, async_get_integrations
from .test_tracker_recovery import _client, _node, _poll, _setup

MAC = "02:AA:BB:CC:DD:20"


@pytest.fixture
def hass_storage():
    """Exercise Store on disk."""
    return {}


@pytest.fixture
def hass_config_dir(tmp_path):
    return str(tmp_path)


@pytest.fixture
def alerts():
    with (
        patch("custom_components.miwifi.updater.LuciClient"),
        patch("custom_components.miwifi.updater.get_async_client", return_value=Mock()),
        patch.object(LuciUpdater, "_build_device", side_effect=lambda d, i: dict(d)),
        patch.object(pn, "async_create", wraps=pn.async_create) as calls,
    ):
        yield calls


def node(hass, n):
    ip = f"192.0.2.{n}"
    entry, updater, platform = _node(hass, ip)
    hass.config_entries.async_update_entry(entry, data={CONF_IP_ADDRESS: ip})
    hass.data[DOMAIN][entry.entry_id][CONF_IP_ADDRESS] = ip
    return entry, updater, platform


def row(entry):
    return _client(entry) | {ATTR_TRACKER_MAC: MAC, ATTR_TRACKER_ENTRY_ID: entry.entry_id}


def mesh(main, leaf):
    main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [{"ip": leaf.ip}]}}


def history(hass, updater):
    return Store(hass, 1, f"miwifi/{updater.ip.replace('.', '_')}_notified_macs.json")


@pytest.mark.parametrize("cold", [False, True])
async def test_history(hass, alerts, cold):
    a, main, platform = node(hass, 1)
    _, leaf, _ = node(hass, 2)
    mesh(main, leaf)
    await history(hass, leaf if cold else main).async_save({MAC.lower(): True})
    main.devices[MAC] = row(a)
    await _setup(hass, a, platform)
    assert alerts.call_count == 0
    assert await history(hass, leaf if cold else main).async_load() == {MAC.lower(): True}


@pytest.mark.parametrize("secondary", [False, True])
async def test_independent(hass, alerts, secondary):
    a, main, pa = node(hass, 1)
    b, other, pb = node(hass, 2)
    if not secondary:
        main.data["topo_graph"] = {"graph": {"leafs": [{"ip": "192.0.2.3"}]}}
        other.data["topo_graph"] = {"graph": {"leafs": [{"ip": "192.0.2.4"}]}}
    main.devices[MAC] = row(a)
    await _setup(hass, a, pa)
    assert alerts.call_count == 1
    await _setup(hass, b, pb)
    device = row(b)
    if secondary:
        device.pop(ATTR_TRACKER_FIRST_SEEN)
        await _poll(hass, other, device)
    else:
        # A census finds the MAC in another entry and skips tracker creation.
        assert other._mass_update_device(device, async_get_integrations(hass))
        await other.add_device(device, action=DeviceAction.SKIP)
        await hass.async_block_till_done()
    assert alerts.call_count == 2
    assert len({c.args[3] for c in alerts.call_args_list}) == 2
    assert len(pa.entities) + len(pb.entities) == 1


async def test_mesh(hass, alerts):
    a, main, pa = node(hass, 1)
    b, leaf, pb = node(hass, 2)
    mesh(main, leaf)
    await _setup(hass, a, pa)
    await _setup(hass, b, pb)
    d = row(a)
    d.pop(ATTR_TRACKER_FIRST_SEEN)
    await asyncio.gather(main.add_device(d), leaf.add_device(row(b)))
    await hass.async_block_till_done()
    assert alerts.call_count == 1
    for entry, updater in ((b, leaf), (a, main)):
        updater.devices.clear()
        hass.data[DOMAIN].pop("notified_macs_store", None)
        await _poll(hass, updater, row(entry))
        assert await history(hass, updater).async_load() == {MAC: True}
    assert alerts.call_count == 1


async def test_restore(hass, alerts):
    a, main, pa = node(hass, 1)
    await main._store.async_save({MAC: row(a)})
    await main._async_prepare_device_restore({})
    assert main.devices[MAC][ATTR_TRACKER_IS_RESTORED]
    await _setup(hass, a, pa)
    assert er.async_get(hass).async_get_entity_id("device_tracker", DOMAIN, f"{DOMAIN}-{MAC.lower()}")
    assert alerts.call_count == 0


async def test_restart_on_other_node(tmp_path, alerts):
    """Restart Core with a fresh Store cache and the same on-disk files."""
    for first in (True, False):
        async with async_test_home_assistant(config_dir=str(tmp_path)) as core:
            try:
                frame.async_setup(core)
                a, main, pa = node(core, 1)
                b, leaf, pb = node(core, 2)
                mesh(main, leaf)
                entry, updater, platform = (a, main, pa) if first else (b, leaf, pb)
                updater.devices[MAC] = row(entry)
                await _setup(core, entry, platform)
                assert alerts.call_count == 1
                assert await history(core, updater).async_load() == {MAC: True}
            finally:
                await core.async_stop(force=True)


async def test_tracking_off(hass, alerts):
    entry, updater, platform = node(hass, 1)
    hass.config_entries.async_update_entry(entry, options={CONF_IS_TRACK_DEVICES: False})
    await _setup(hass, entry, platform)
    device = row(entry)
    device.pop(ATTR_TRACKER_FIRST_SEEN)
    await _poll(hass, updater, device)
    assert alerts.call_count == 0
    assert await history(hass, updater).async_load() is None


@pytest.mark.parametrize("independent", [False, True])
async def test_registered_without_history(hass, alerts, independent):
    """An upgrade must not reannounce the registered clients on their own network."""
    a, main, pa = node(hass, 1)
    b, other, pb = node(hass, 2)
    registry = er.async_get(hass)
    clients = [MAC] if independent else [f"02:AA:BB:CC:DD:{n:02X}" for n in range(8)]
    for mac in clients:
        registry.async_get_or_create(
            "device_tracker", DOMAIN, f"{DOMAIN}-{mac.lower()}", config_entry=a
        )
    if independent:
        # The old platform is already live when the other network starts.
        main.devices[MAC] = row(a) | {ATTR_TRACKER_IS_RESTORED: True}
        await _setup(hass, a, pa)
        assert not alerts.called
        await other.add_device(row(b))
        eid = registry.async_get_entity_id("device_tracker", DOMAIN, f"{DOMAIN}-{MAC.lower()}")
        assert registry.async_get(eid).config_entry_id == b.entry_id
        await _setup(hass, b, pb)
        assert alerts.call_count == 1
        assert await history(hass, other).async_load() == {MAC: True}
        return

    for mac in clients:
        await main.add_device(row(a) | {ATTR_TRACKER_MAC: mac})
    await _setup(hass, a, pa)
    assert len(pa.entities) == len(clients)
    assert alerts.call_count == 0
