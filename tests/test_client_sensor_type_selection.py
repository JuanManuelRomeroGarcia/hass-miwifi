"""A client sensor type left out of the selection is only not created.

Its registry rows keep everything the user set on them, and nothing writes to
them: selecting the type again, or running a release without the selection,
brings back the same entities, and no setup adds registry updates.

Runs on a real Home Assistant core (pytest-homeassistant-custom-component).
The options are saved through the same HTTP API the frontend uses, so the form
is serialized and the submission validated by the core under test.
"""

from __future__ import annotations

import logging
from contextlib import ExitStack
from http import HTTPStatus
from unittest.mock import patch

import pytest
from homeassistant.components.sensor import SensorEntity
from homeassistant.const import CONF_IP_ADDRESS, CONF_PASSWORD
from homeassistant.core import HomeAssistant
from homeassistant.helpers import area_registry as ar
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import label_registry as lr
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    MockEntityPlatform,
    async_capture_events,
)

from custom_components.miwifi import helper
from custom_components.miwifi.const import (
    ATTR_TRACKER_IP,
    ATTR_TRACKER_MAC,
    ATTR_TRACKER_UPDATER_ENTRY_ID,
    CONF_DEVICE_SENSOR_TYPES,
    CONF_DEVICE_SENSORS_GLOBAL,
    CONF_ENABLE_DEVICE_SENSORS,
    DOMAIN,
    SIGNAL_NEW_DEVICE,
    UPDATER,
)
from custom_components.miwifi.sensor import (
    DEVICE_SENSOR_TYPES,
    MIWIFI_DEVICE_SENSORS,
    _async_add_all_sensors_later,
    _device_sensor_types,
    async_setup_entry,
)
from tests.setup import async_mock_luci_client, async_setup

# A client of device_list_data.json.
CLIENT = "00:00:00:00:00:01"
# Left out and selected again: one with every customization a user can make,
# one created disabled that the user enabled, one the user disabled, and one
# the user hid.
LEFT_OUT = ("ip", "signal", "down_speed", "online")
# Types whose entities start enabled; the others are created disabled.
ENABLED_BY_DEFAULT = frozenset(
    desc.key for desc in MIWIFI_DEVICE_SENSORS if desc.entity_registry_enabled_default
)


def _uid(key: str, mac: str = CLIENT) -> str:
    return f"{DOMAIN}-dev-{mac.lower()}-{key}"


@pytest.fixture(autouse=True)
def isolate_global_caches(monkeypatch):
    """Saving the global step caches the log level and panel state per process."""
    monkeypatch.setattr(helper, "_global_log_level_cache", None)
    monkeypatch.setattr(helper, "_global_panel_state_cache", None)


@pytest.fixture
def router():
    """A router answering from the fixtures, without the fixed waits between calls."""
    with (
        patch("custom_components.miwifi.updater.LuciClient") as client,
        patch("custom_components.miwifi.async_start_discovery", return_value=None),
        patch("custom_components.miwifi.DEFAULT_SLEEP", 0),
        patch("custom_components.miwifi.updater.DEFAULT_CALL_DELAY", 0),
    ):
        yield client


async def _router_entry(hass: HomeAssistant, router, options: dict) -> MockConfigEntry:
    """Add a router entry, not set up yet, with options an earlier save wrote."""
    await async_mock_luci_client(router)
    _, entry = await async_setup(hass)
    hass.config_entries.async_update_entry(entry, options=options)
    return entry


async def _start(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)


async def _restart(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)


def _rows(hass: HomeAssistant, keys) -> dict[str, er.RegistryEntry]:
    registry = er.async_get(hass)
    return {
        key: registry.async_get(registry.async_get_entity_id("sensor", DOMAIN, _uid(key)))
        for key in keys
    }


def _live(hass: HomeAssistant, entity_id: str) -> bool:
    """Provided by a platform now, not a state restored for a missing entity."""
    state = hass.states.get(entity_id)
    return state is not None and not state.attributes.get("restored")


def _writes(events, entity_ids) -> list:
    """Registry updates and removals of these entities."""
    entity_ids = set(entity_ids)
    return [
        event.data
        for event in events
        if event.data["action"] in ("update", "remove")
        and event.data["entity_id"] in entity_ids
    ]


async def _options_api(hass: HomeAssistant, hass_client):
    """Post to the options flow API as the frontend does."""
    assert await async_setup_component(hass, "config", {})
    client = await hass_client()

    async def post(path: str, payload: dict) -> tuple[HTTPStatus, dict]:
        response = await client.post(
            f"/api/config/config_entries/options/flow{path}", json=payload
        )
        return HTTPStatus(response.status), await response.json()

    return post


async def _open_global_form(post, entry_id: str) -> dict:
    status, menu = await post("", {"handler": entry_id})
    assert status == HTTPStatus.OK and menu["type"] == "menu"
    assert "global_settings" in menu["menu_options"]
    status, form = await post(f"/{menu['flow_id']}", {"next_step_id": "global_settings"})
    assert status == HTTPStatus.OK and form["type"] == "form"
    return form


def _field(form: dict, name: str) -> dict:
    return next(field for field in form["data_schema"] if field["name"] == name)


async def _save_types(hass: HomeAssistant, post, entry_id: str, types: list[str]) -> None:
    """Submit the global form with its defaults and this selection, then let it reload."""
    form = await _open_global_form(post, entry_id)
    user_input = {
        field["name"]: field["default"]
        for field in form["data_schema"]
        if "default" in field
    }
    user_input[CONF_DEVICE_SENSOR_TYPES] = types
    status, result = await post(f"/{form['flow_id']}", user_input)
    assert status == HTTPStatus.OK and result["type"] == "create_entry", result
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_global_form_is_served_and_validated_by_the_core(
    hass: HomeAssistant, hass_client
) -> None:
    """The selector reaches the frontend whole, and unknown types are refused."""
    entry = MockConfigEntry(
        domain=DOMAIN, data={CONF_IP_ADDRESS: "192.0.2.1", CONF_PASSWORD: "x"}
    )
    entry.add_to_hass(hass)
    post = await _options_api(hass, hass_client)

    form = await _open_global_form(post, entry.entry_id)
    field = _field(form, CONF_DEVICE_SENSOR_TYPES)
    assert field["default"] == list(DEVICE_SENSOR_TYPES)
    select = field["selector"]["select"]
    assert select["options"] == list(DEVICE_SENSOR_TYPES)
    assert select["multiple"] is True
    assert select["mode"] == "list"
    assert select["translation_key"] == CONF_DEVICE_SENSOR_TYPES

    status, _ = await post(
        f"/{form['flow_id']}", {CONF_DEVICE_SENSOR_TYPES: ["ip", "no_such_type"]}
    )
    assert status == HTTPStatus.BAD_REQUEST
    assert CONF_DEVICE_SENSOR_TYPES not in entry.options

    # The same form accepts a valid selection, stored in the order of the types.
    status, result = await post(
        f"/{form['flow_id']}", {CONF_DEVICE_SENSOR_TYPES: ["online", "ip"]}
    )
    assert status == HTTPStatus.OK and result["type"] == "create_entry", result
    assert entry.options[CONF_DEVICE_SENSOR_TYPES] == ["ip", "online"]


async def test_deselect_and_reselect_keep_every_user_customization(
    hass: HomeAssistant, hass_client, router
) -> None:
    entry = await _router_entry(
        hass, router, {CONF_ENABLE_DEVICE_SENSORS: True, CONF_DEVICE_SENSORS_GLOBAL: 1}
    )
    registry = er.async_get(hass)
    # The user had enabled this type, which is created disabled.
    registry.async_get_or_create(
        "sensor", DOMAIN, _uid("signal"), config_entry=entry, disabled_by=None
    )
    await _start(hass, entry)
    for key in DEVICE_SENSOR_TYPES:
        assert registry.async_get_entity_id("sensor", DOMAIN, _uid(key)), key

    # What a user can set on an entity.
    area = ar.async_get(hass).async_create("Living room")
    label = lr.async_get(hass).async_create("Network")
    registry.async_update_entity(
        registry.async_get_entity_id("sensor", DOMAIN, _uid("ip")),
        new_entity_id="sensor.living_room_tv_ip",
        name="TV address",
        icon="mdi:television",
        area_id=area.id,
        labels={label.label_id},
        aliases={"tv ip"},
    )
    registry.async_update_entity_options(
        "sensor.living_room_tv_ip", "sensor", {"custom": "kept"}
    )
    registry.async_update_entity(
        registry.async_get_entity_id("sensor", DOMAIN, _uid("online")),
        hidden_by=er.RegistryEntryHider.USER,
    )
    registry.async_update_entity(
        registry.async_get_entity_id("sensor", DOMAIN, _uid("down_speed")),
        disabled_by=er.RegistryEntryDisabler.USER,
    )
    await hass.async_block_till_done(wait_background_tasks=True)

    rows = _rows(hass, LEFT_OUT)
    assert rows["ip"].entity_id == "sensor.living_room_tv_ip"
    assert rows["signal"].disabled_by is None
    assert rows["down_speed"].disabled_by is er.RegistryEntryDisabler.USER
    enabled = [rows[key].entity_id for key in ("ip", "signal", "online")]
    assert all(_live(hass, entity_id) for entity_id in enabled)

    post = await _options_api(hass, hass_client)
    events = async_capture_events(hass, er.EVENT_ENTITY_REGISTRY_UPDATED)

    # Left out: no longer provided, and their rows are not written to.
    selected = [key for key in DEVICE_SENSOR_TYPES if key not in LEFT_OUT]
    await _save_types(hass, post, entry.entry_id, selected)
    assert entry.options[CONF_DEVICE_SENSOR_TYPES] == selected
    assert _rows(hass, LEFT_OUT) == rows
    assert not any(_live(hass, entity_id) for entity_id in enabled)
    assert _live(hass, _rows(hass, ["connection"])["connection"].entity_id)

    # Selected again: the same entities come back as the user left them.
    await _save_types(hass, post, entry.entry_id, list(DEVICE_SENSOR_TYPES))
    assert CONF_DEVICE_SENSOR_TYPES not in entry.options
    assert _rows(hass, LEFT_OUT) == rows
    assert all(_live(hass, entity_id) for entity_id in enabled)
    assert hass.states.get("sensor.living_room_tv_ip").name.endswith("TV address")
    assert hass.states.get(rows["down_speed"].entity_id) is None

    assert _writes(events, (row.entity_id for row in rows.values())) == []
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_upgrade_downgrade_and_upgrade_again_keep_rows_and_selection(
    hass: HomeAssistant, hass_client, router
) -> None:
    """The option absent, then saved, then ignored by an earlier release, then back."""
    # Saved by a release without the option: every type is created, as before.
    entry = await _router_entry(
        hass, router, {CONF_ENABLE_DEVICE_SENSORS: True, CONF_DEVICE_SENSORS_GLOBAL: 3}
    )
    await _start(hass, entry)
    registry = er.async_get(hass)
    registry.async_update_entity(
        registry.async_get_entity_id("sensor", DOMAIN, _uid("ip")),
        new_entity_id="sensor.tv_ip",
        name="TV address",
    )
    await hass.async_block_till_done(wait_background_tasks=True)
    rows = _rows(hass, DEVICE_SENSOR_TYPES)
    client_sensors = [row.entity_id for row in rows.values()]
    left_out = [rows[key].entity_id for key in ("ip", "online")]
    events = async_capture_events(hass, er.EVENT_ENTITY_REGISTRY_UPDATED)

    # Upgrade: with the option absent a restart provides every type again and
    # writes nothing to the registry.
    await _restart(hass, entry)
    assert all(_live(hass, entity_id) for entity_id in left_out)
    assert _writes(events, client_sensors) == []

    # This release saves a selection.
    post = await _options_api(hass, hass_client)
    selected = [key for key in DEVICE_SENSOR_TYPES if key not in ("ip", "online")]
    await _save_types(hass, post, entry.entry_id, selected)
    assert not any(_live(hass, entity_id) for entity_id in left_out)

    # Downgrade: an earlier release does not read the option and creates every
    # type, which this release does without a selection. The rows are still
    # there, so the entities come back as the user left them.
    with patch(
        "custom_components.miwifi.sensor._device_sensor_types",
        return_value=frozenset(DEVICE_SENSOR_TYPES),
    ):
        await _restart(hass, entry)
        assert all(_live(hass, entity_id) for entity_id in left_out)
        assert hass.states.get("sensor.tv_ip").name.endswith("TV address")
        # Its global step copies the options it does not know and counts the save.
        hass.config_entries.async_update_entry(
            entry,
            options={
                **entry.options,
                CONF_DEVICE_SENSORS_GLOBAL: entry.options[CONF_DEVICE_SENSORS_GLOBAL] + 1,
            },
        )
        await hass.async_block_till_done(wait_background_tasks=True)
    assert entry.options[CONF_DEVICE_SENSOR_TYPES] == selected

    # Upgrade again: the selection the user saved applies again.
    await _restart(hass, entry)
    assert not any(_live(hass, entity_id) for entity_id in left_out)
    assert _rows(hass, DEVICE_SENSOR_TYPES) == rows
    assert _writes(events, client_sensors) == []
    assert await hass.config_entries.async_unload(entry.entry_id)


class _RouterSensor(SensorEntity):
    """Stands in for a router's own sensor, which is outside these tests."""

    _attr_should_poll = False

    def __init__(self, unique_id: str) -> None:
        self._attr_unique_id = unique_id


def _client_sensors_only() -> ExitStack:
    stack = ExitStack()
    stack.enter_context(patch("custom_components.miwifi.sensor.MIWIFI_SENSORS", []))
    stack.enter_context(
        patch("custom_components.miwifi.sensor._is_cb0401v2", return_value=False)
    )
    for name in ("MiWifiTopologyGraphSensor", "MiWifiConfigSensor", "MiWifiNATRulesSensor"):
        stack.enter_context(
            patch(
                f"custom_components.miwifi.sensor.{name}",
                side_effect=lambda updater, kind=name: _RouterSensor(f"{kind}-{updater.name}"),
            )
        )
    return stack


def _mesh_node(
    hass: HomeAssistant, ip: str, mac: str, is_main: bool, options: dict
) -> tuple[MockConfigEntry, DataUpdateCoordinator, MockEntityPlatform]:
    """A router entry serving one client, with its own sensor platform."""
    entry = MockConfigEntry(domain=DOMAIN, title=ip, unique_id=ip, options=options)
    entry.add_to_hass(hass)
    updater = DataUpdateCoordinator(
        hass, logging.getLogger(__name__), config_entry=entry, name=entry.entry_id
    )
    updater.data = {"topo_graph": {"graph": {"is_main": is_main}}}
    updater.devices = {
        mac: {
            ATTR_TRACKER_MAC: mac,
            ATTR_TRACKER_IP: f"{ip}0",
            ATTR_TRACKER_UPDATER_ENTRY_ID: entry.entry_id,
        }
    }
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = {UPDATER: updater}
    platform = MockEntityPlatform(hass, domain="sensor", platform_name=DOMAIN)
    platform.config_entry = entry
    platform.async_prepare()
    return entry, updater, platform


async def test_mesh_entries_create_only_the_selection_and_keep_every_row(
    hass: HomeAssistant, caplog
) -> None:
    """Three router entries, each serving its own client, follow one selection."""
    clients = ("02:00:00:00:01:01", "02:00:00:00:01:02", "02:00:00:00:01:03")
    nodes = [
        _mesh_node(hass, "192.0.2.1", clients[0], True,
                   {CONF_ENABLE_DEVICE_SENSORS: True, CONF_DEVICE_SENSORS_GLOBAL: 1}),
        _mesh_node(hass, "192.0.2.2", clients[1], False, {}),
        _mesh_node(hass, "192.0.2.3", clients[2], False, {}),
    ]
    (main, *_), (node_a, updater_a, platform_a), (node_b, *_) = nodes
    registry = er.async_get(hass)

    def live(platform: MockEntityPlatform) -> set[str]:
        return {
            entity.unique_id
            for entity in platform.entities.values()
            if entity.unique_id.startswith(f"{DOMAIN}-dev-")
        }

    # An earlier run without a selection: every node provides every type of
    # its client, and the user renames one entity per client.
    with _client_sensors_only():
        for entry, _updater, platform in nodes:
            await _async_add_all_sensors_later(hass, entry, platform._async_schedule_add_entities)
        await hass.async_block_till_done()
    for (entry, _updater, platform), mac in zip(nodes, clients):
        assert live(platform) == {_uid(key, mac) for key in ENABLED_BY_DEFAULT}
        registry.async_update_entity(
            registry.async_get_entity_id("sensor", DOMAIN, _uid("online", mac)),
            new_entity_id=f"sensor.custom_online_{mac[-1]}",
        )
        await platform.async_reset()
    rows = {
        _uid(key, mac): registry.async_get(registry.async_get_entity_id("sensor", DOMAIN, _uid(key, mac)))
        for mac in clients
        for key in DEVICE_SENSOR_TYPES
    }

    # A selection saved on the main, then a later one on another node: the
    # later save is the mesh's, whichever entry holds it.
    hass.config_entries.async_update_entry(
        main, options={**main.options, CONF_DEVICE_SENSORS_GLOBAL: 2, CONF_DEVICE_SENSOR_TYPES: ["ip"]}
    )
    selected = [key for key in DEVICE_SENSOR_TYPES if key not in ("online", "down_speed")]
    hass.config_entries.async_update_entry(
        node_b,
        options={
            CONF_ENABLE_DEVICE_SENSORS: True,
            CONF_DEVICE_SENSORS_GLOBAL: 3,
            CONF_DEVICE_SENSOR_TYPES: selected,
        },
    )
    assert _device_sensor_types(hass) == set(selected)
    events = async_capture_events(hass, er.EVENT_ENTITY_REGISTRY_UPDATED)

    # Every node sets up again and creates the selected types of its client.
    with _client_sensors_only():
        for entry, _updater, platform in nodes:
            await async_setup_entry(hass, entry, platform._async_schedule_add_entities)
        await hass.async_block_till_done()
    for (_entry, _updater, platform), mac in zip(nodes, clients):
        assert live(platform) == {_uid(key, mac) for key in ENABLED_BY_DEFAULT & set(selected)}
        assert not _live(hass, f"sensor.custom_online_{mac[-1]}")

    def current(uids) -> dict[str, er.RegistryEntry]:
        return {
            uid: registry.async_get(registry.async_get_entity_id("sensor", DOMAIN, uid))
            for uid in uids
        }

    # No row was removed or rewritten by the setups, on any node.
    assert current(rows) == rows
    assert _writes(events, (row.entity_id for row in rows.values())) == []

    # The main's client roams to a node: the node adds no duplicate of the
    # sensors the main still provides, and no unselected type. (Handing over
    # the selected rows the main does not provide, the ones created disabled,
    # is client ownership and outside the selection.)
    caplog.set_level(logging.ERROR)
    roamed = {**nodes[0][1].devices[clients[0]], ATTR_TRACKER_UPDATER_ENTRY_ID: node_a.entry_id}
    updater_a.devices[clients[0]] = roamed
    async_dispatcher_send(hass, SIGNAL_NEW_DEVICE, roamed)
    await hass.async_block_till_done()
    assert "does not generate unique IDs" not in caplog.text
    assert live(platform_a) == {_uid(key, clients[1]) for key in ENABLED_BY_DEFAULT & set(selected)}
    unselected = {
        _uid(key, mac) for mac in clients for key in DEVICE_SENSOR_TYPES if key not in selected
    }
    assert current(unselected) == {uid: rows[uid] for uid in unselected}
    assert _writes(events, (rows[uid].entity_id for uid in unselected)) == []
    assert not [event for event in events if event.data["action"] == "remove"]

    for _entry, updater, _platform in nodes:
        await updater.async_shutdown()
