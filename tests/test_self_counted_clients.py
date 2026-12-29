"""Client counters of a node that counts its own clients, without a HA runtime.

A repeater or access point without force load skips the counter reset at the
top of the cycle, because the main pushes its clients in. When the node's own
misystem/devicelist lists clients with no parent among the configured nodes -
the main of a mesh in access point mode does - it counts them itself, and the
counters must hold this cycle's clients, not the sum of every cycle so far.

The real LuciUpdater methods are executed from their AST with API doubles, as
in test_issue_regressions.py. Run: python -B tests/test_self_counted_clients.py
"""
from __future__ import annotations

import ast
import asyncio
import contextlib
from datetime import datetime, timezone
import importlib
from pathlib import Path
import sys
import time
from time import monotonic
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / "custom_components/miwifi"

try:
    import homeassistant.const  # noqa: F401
except ImportError:
    class _Platform:
        def __getattr__(self, name):
            return name.lower()

    _ha = ModuleType("homeassistant")
    _ha_const = ModuleType("homeassistant.const")
    _ha_const.Platform = _Platform()
    _ha.const = _ha_const
    sys.modules.setdefault("homeassistant", _ha)
    sys.modules.setdefault("homeassistant.const", _ha_const)

# const.py and enum.py need nothing from HA but Platform: load them without
# running the integration's __init__.py.
_package = ModuleType("_miwifi_self_counted")
_package.__path__ = [str(COMPONENT)]
sys.modules[_package.__name__] = _package
const = importlib.import_module(f"{_package.__name__}.const")
enum = importlib.import_module(f"{_package.__name__}.enum")
Connection, DeviceAction, Mode = enum.Connection, enum.DeviceAction, enum.Mode

UPDATER_METHODS = {
    "is_repeater",
    "_counters_pushed_by_parent",
    "_counts_own_clients",
    "reset_counter",
    "add_device",
    "_async_prepare_device_list",
    "_leaf_entry_from_other_nodes",
    "_async_apply_leaf_client_count",
    "_has_recent_parent_census",
    "_retain_mesh_owner",
}

MAIN_IP, LEAF_IP = "192.0.2.1", "192.0.2.2"
MAIN_MAC, LEAF_MAC = "00:00:00:00:00:01", "00:00:00:00:00:02"


def _parse(filename):
    return ast.parse((COMPONENT / filename).read_text(encoding="utf-8"))


def _exec(node, filename, namespace):
    module = ast.Module(
        body=[ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0), node],
        type_ignores=[],
    )
    exec(compile(ast.fix_missing_locations(module), filename, "exec"), namespace)


def load_updater(integrations):
    """Return LuciUpdater with only the methods used by the counter paths."""

    helper = ModuleType(f"{_package.__name__}.helper")
    helper.__dict__.update(
        datetime=datetime,
        dt_util=Mock(get_default_time_zone=lambda: datetime.now().astimezone().tzinfo),
        time=time,
    )
    for item in _parse("helper.py").body:
        if (
            isinstance(item, ast.FunctionDef)
            and item.name in {"_system_timestamp", "parse_last_activity"}
        ) or (
            isinstance(item, ast.AnnAssign)
            and isinstance(item.target, ast.Name)
            and item.target.id == "LAST_ACTIVITY_CLOCK_SLACK"
        ):
            _exec(item, "helper.py", helper.__dict__)
    sys.modules[helper.__name__] = helper

    namespace = {name: getattr(const, name) for name in dir(const) if name.isupper()}
    namespace |= {
        "__package__": _package.__name__,
        "asyncio": Mock(sleep=AsyncMock()),
        "contextlib": contextlib,
        "datetime": datetime,
        # Home Assistant's local time, for the last activity: the system's here.
        "dt_util": Mock(now=datetime.now),
        "monotonic": monotonic,
        "utcnow": lambda: datetime.now(timezone.utc),
        "Connection": Connection,
        "DeviceAction": DeviceAction,
        "Mode": Mode,
        "_LOGGER": Mock(),
        "async_dispatcher_send": Mock(),
        "async_get_integrations": lambda hass: integrations,
        "CONF_IP_ADDRESS": "ip_address",
        "LuciError": type("LuciError", (Exception,), {}),
        "get_purged_clients": lambda hass: Mock(async_blocked=AsyncMock(return_value=False)),
        # These AST-isolated tests model the default, disabled containment path.
        "manager_for": lambda hass, entry_id: None,
        "get_mac_replacement": lambda hass: Mock(async_candidates=AsyncMock(return_value=set())),
        "async_retire_macs": AsyncMock(),
    }

    # Load the real predicate without importing Home Assistant's storage layer.
    confirmed_online = next(
        item for item in _parse("purged_clients.py").body
        if isinstance(item, ast.FunctionDef) and item.name == "_confirmed_online"
    )
    _exec(confirmed_online, "purged_clients.py", namespace)

    # Module-level helpers and constants the counter paths may call. Taken by
    # kind rather than by name, so a helper added to device_list is picked up.
    tree = _parse("updater.py")
    for item in tree.body:
        if isinstance(item, ast.FunctionDef):
            # A helper decorated with a HA-only decorator is not one of them.
            with contextlib.suppress(NameError):
                _exec(item, "updater.py", namespace)
        elif isinstance(item, (ast.Assign, ast.AnnAssign)):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            if all(isinstance(target, ast.Name) and target.id.isupper() for target in targets):
                with contextlib.suppress(NameError):
                    _exec(item, "updater.py", namespace)

    node = next(item for item in tree.body if isinstance(item, ast.ClassDef) and item.name == "LuciUpdater")
    node.bases = []
    node.body = [
        item
        for item in node.body
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name in UPDATER_METHODS
    ]
    _exec(node, "updater.py", namespace)
    return namespace["LuciUpdater"]


def client(number, connection, parent=""):
    return {
        "mac": f"00:00:00:00:01:{number:02X}",
        "parent": parent,
        "isap": 0,
        "ip": [{"ip": f"192.0.2.{100 + number}", "active": 1}],
        "connection": connection,
    }


def node(mac, ip):
    """A mesh node as misystem/devicelist lists it: skipped, but maps `parent`."""

    return {"mac": mac, "parent": "", "isap": 8, "ip": [{"ip": ip, "active": 1}]}


class Mesh:
    """Configured nodes, keyed by IP like async_get_integrations()."""

    def __init__(self):
        self.integrations = {}
        self.cls = load_updater(self.integrations)

    def add(self, ip, mac, mode, is_force_load=False):
        updater = self.cls()
        updater.ip = ip
        updater.is_force_load = is_force_load
        updater.data = {const.ATTR_SENSOR_MODE: mode, const.ATTR_DEVICE_MAC_ADDRESS: mac}
        updater.devices = {}
        updater.luci = Mock()
        # These tests isolate census/counter routing. Metrics do not add clients.
        updater.luci.client_details = AsyncMock(return_value={"code": 0, "devices": []})
        updater.hass = Mock(data={})
        updater.hass.config_entries.async_entries = lambda domain: []
        updater._is_first_update = True
        updater._forget_mesh_node = lambda *args, **kwargs: None
        # Registry work on the node's device row, not part of the counters.
        updater._async_record_backhaul_aliases = AsyncMock()
        updater.new_device_callback = None
        updater._entry_id = f"entry-{ip}"
        updater._moved_devices = []
        updater._counters_reset_this_cycle = False
        updater._parent_push_pending = False
        updater._scan_interval = 20
        updater.timeout = 20
        updater._build_device = lambda device, integrations=None: dict(device)
        updater._resolve_connection = lambda device: device.get("connection")
        updater._mass_update_device = lambda device, integrations: False
        updater._has_dedicated_iot_wifi = lambda: False
        self.integrations[ip] = {const.UPDATER: updater}
        return updater


async def cycle(updater, devicelist):
    """The counter steps of LuciUpdater.update(), in their order."""

    updater._counters_reset_this_cycle = False  # update()
    if not (updater.is_repeater and updater.is_force_load):  # _async_prepare_devices()
        updater.reset_counter()
    updater.luci.device_list = AsyncMock(return_value={"list": devicelist})
    await updater._async_prepare_device_list(updater.data)
    await updater._async_apply_leaf_client_count()


def counters(updater):
    return {
        key: updater.data.get(key, 0)
        for key in (
            const.ATTR_SENSOR_DEVICES,
            const.ATTR_SENSOR_DEVICES_LAN,
            const.ATTR_SENSOR_DEVICES_2_4,
            const.ATTR_SENSOR_DEVICES_5_0,
        )
    }


COUNTER_KEYS = (
    const.ATTR_SENSOR_DEVICES,
    const.ATTR_SENSOR_DEVICES_LAN,
    const.ATTR_SENSOR_DEVICES_GUEST,
    const.ATTR_SENSOR_DEVICES_2_4,
    const.ATTR_SENSOR_DEVICES_5_0,
    const.ATTR_SENSOR_DEVICES_5_0_GAME,
    const.ATTR_SENSOR_DEVICES_IOT,
)
NO_CLIENTS = dict.fromkeys(COUNTER_KEYS, 0)


def all_counters(updater):
    """The total and every per-connection counter."""

    return {key: updater.data.get(key, 0) for key in COUNTER_KEYS}


OWN_CLIENTS = [
    client(1, Connection.LAN),
    client(2, Connection.LAN),
    client(3, Connection.WIFI_2_4),
    client(4, Connection.WIFI_5_0),
]
OWN_COUNTERS = {"devices": 4, "devices_lan": 2, "devices_2_4": 1, "devices_5_0": 1}


class SelfCountedClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_unrelated_mesh_parent_is_routed_even_with_a_pending_decision(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.MESH)
        native = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        row = client(42, Connection.WIFI_2_4, parent=LEAF_MAC)
        manager = SimpleNamespace(
            principal=main._entry_id,
            record_signal=Mock(),
            decisions={row['mac']: object()},
            begin=lambda updater: object(), observe=lambda *args: None,
            should_intercept=lambda *args: False,
            overlay=lambda hass, entry_id, value: value,
        )
        mesh.cls._async_prepare_device_list.__globals__['manager_for'] = (
            lambda hass, entry_id: manager if hass is main.hass else None
        )
        await cycle(main, [node(LEAF_MAC, LEAF_IP), row])
        self.assertIn(row['mac'], native.devices)
        manager.record_signal.assert_called_once()

    async def test_parent_census_reclaims_restored_moved_client(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        returning = client(10, Connection.WIFI_2_4, parent=LEAF_MAC)
        leaf.devices[returning["mac"]] = dict(returning)
        leaf._moved_devices = [returning["mac"], returning["mac"]]
        pushed = [returning, client(11, Connection.WIFI_5_0, parent=LEAF_MAC)]
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        self.assertEqual(counters(leaf)["devices"], 2)
        self.assertNotIn(returning["mac"], leaf._moved_devices)
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        self.assertEqual(counters(leaf)["devices"], 2)

    async def test_parent_census_survives_multiple_leaf_refreshes(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        topology_leaf = {"ip": LEAF_IP, "onlines": 4}
        main.data["topo_graph"] = {"graph": {"leafs": [topology_leaf]}}
        pushed = [client(index, Connection.WIFI_2_4, parent=LEAF_MAC)
                  for index in range(10, 20)]
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        for _ in range(3):
            await cycle(leaf, [])
            self.assertEqual(counters(leaf)["devices"], 10)
            self.assertEqual(counters(leaf)["devices_2_4"], 10)
        topology_leaf["onlines"] = 14
        await cycle(leaf, [])
        self.assertEqual(counters(leaf)["devices"], 10)

    async def test_topology_fallback_when_parent_census_expires_or_unloads(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"leafs": [{"ip": LEAF_IP, "onlines": 4}]}}
        pushed = [client(index, Connection.WIFI_2_4, parent=LEAF_MAC)
                  for index in range(10, 20)]
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        await cycle(leaf, [])
        leaf._parent_census_at = monotonic() - 81
        await cycle(leaf, [])
        self.assertEqual(counters(leaf)["devices"], 4)

        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        replacement = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        replacement.data["topo_graph"] = main.data["topo_graph"]
        await cycle(leaf, [])
        self.assertEqual(counters(leaf)["devices"], 4)

    async def test_fresh_parent_census_tracks_clients_leaving(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"leafs": [{"ip": LEAF_IP, "onlines": 10}]}}
        pushed = [client(index, Connection.WIFI_2_4, parent=LEAF_MAC)
                  for index in range(10, 20)]
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
        await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed[:1]])
        for _ in range(3):
            await cycle(leaf, [])
            self.assertEqual(counters(leaf)["devices"], 1)

    async def test_leaf_counters_follow_its_last_client_leaving(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        topology_leaf = {"ip": LEAF_IP, "onlines": 1}
        main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [topology_leaf]}}
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])
        await cycle(leaf, [])
        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 1, "devices_2_4": 1})

        topology_leaf["onlines"] = 0
        await cycle(main, [node(LEAF_MAC, LEAF_IP)])
        for _ in range(3):
            await cycle(leaf, [])
            self.assertEqual(all_counters(leaf), NO_CLIENTS)

    async def test_topology_counts_a_leaf_the_census_has_emptied(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        topology_leaf = {"ip": LEAF_IP, "onlines": 1}
        main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [topology_leaf]}}
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])
        await cycle(leaf, [])

        # devicelist no longer names the leaf's clients, the topology still
        # counts three: the total is the topology's, no band is the old push's.
        topology_leaf["onlines"] = 3
        await cycle(main, [node(LEAF_MAC, LEAF_IP)])
        await cycle(leaf, [])
        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 3})

        # Zeroed once: the next census leaves the topology's total alone.
        await cycle(main, [node(LEAF_MAC, LEAF_IP)])
        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 3})
        await cycle(leaf, [])
        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 3})

    async def test_failed_or_partial_census_keeps_the_pushed_counts(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])
        pushed = {**NO_CLIENTS, "devices": 1, "devices_2_4": 1}

        for response in ({"code": 1, "list": []}, {"code": 0}):
            main.luci.device_list = AsyncMock(return_value=response)
            await main._async_prepare_device_list(main.data)
            self.assertEqual(all_counters(leaf), pushed)

        luci_error = type(main)._async_prepare_device_list.__globals__["LuciError"]
        main.luci.device_list = AsyncMock(side_effect=luci_error())
        main.hass.async_add_executor_job = AsyncMock()  # the debug log line
        await main._async_prepare_device_list(main.data)
        self.assertEqual(all_counters(leaf), pushed)

    async def test_census_of_another_node_keeps_the_pushed_counts(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        other = mesh.add("192.0.2.3", "00:00:00:00:00:03", Mode.DEFAULT)
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])

        await cycle(other, [])

        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 1, "devices_2_4": 1})

    async def test_census_of_the_reloaded_main_still_empties_its_leaf(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])

        reloaded = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        await cycle(reloaded, [node(LEAF_MAC, LEAF_IP)])

        self.assertEqual(all_counters(leaf), NO_CLIENTS)

    async def test_census_keeps_the_pushed_counts_of_a_leaf_it_cannot_route_to(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        await cycle(main, [node(LEAF_MAC, LEAF_IP), client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])

        # Neither the leaf's MAC nor its node row is known: a client of the
        # leaf could not have been routed to it, so the census proves nothing.
        del leaf.data[const.ATTR_DEVICE_MAC_ADDRESS]
        await cycle(main, [])

        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 1, "devices_2_4": 1})

    async def test_census_leaves_a_leaf_it_never_pushed_to_the_topology(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [{"ip": LEAF_IP, "onlines": 2}]}}

        for _ in range(3):
            await cycle(main, [node(LEAF_MAC, LEAF_IP)])
            await cycle(leaf, [])
            self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 2})

    async def test_leaf_that_lists_its_clients_under_itself_follows_the_last_one_leaving(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [{"ip": LEAF_IP, "onlines": 0}]}}
        await cycle(leaf, [client(10, Connection.WIFI_2_4, parent=LEAF_MAC)])
        self.assertEqual(all_counters(leaf), {**NO_CLIENTS, "devices": 1, "devices_2_4": 1})

        for _ in range(3):
            await cycle(leaf, [])
            self.assertEqual(all_counters(leaf), NO_CLIENTS)

    async def test_topology_fallback_without_a_parent_census(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"leafs": [{"ip": LEAF_IP, "onlines": 4}]}}
        await cycle(leaf, [])
        self.assertEqual(counters(leaf)["devices"], 4)

    async def test_access_point_counts_its_own_clients_once_per_cycle(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.ACCESS_POINT)

        for _ in range(3):
            await cycle(main, OWN_CLIENTS)

        self.assertEqual(counters(main), OWN_COUNTERS)

    async def test_access_point_follows_clients_that_leave(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.ACCESS_POINT)

        await cycle(main, OWN_CLIENTS)
        await cycle(main, OWN_CLIENTS[:1])
        self.assertEqual(counters(main), {"devices": 1, "devices_lan": 1, "devices_2_4": 0, "devices_5_0": 0})

        await cycle(main, [])
        self.assertEqual(counters(main)[const.ATTR_SENSOR_DEVICES], 0)

    async def test_mesh_main_counts_its_own_clients_and_pushes_the_leafs(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.ACCESS_POINT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        devicelist = [
            node(LEAF_MAC, LEAF_IP),
            *OWN_CLIENTS,
            client(10, Connection.WIFI_2_4, parent=LEAF_MAC),
            client(11, Connection.WIFI_5_0, parent=LEAF_MAC),
        ]

        for _ in range(3):
            await cycle(main, devicelist)

        self.assertEqual(counters(main), OWN_COUNTERS)
        self.assertEqual(counters(leaf), {"devices": 2, "devices_lan": 0, "devices_2_4": 1, "devices_5_0": 1})

    async def test_leaf_with_no_client_of_its_own_keeps_the_pushed_counts(self):
        mesh = Mesh()
        main = mesh.add(MAIN_IP, MAIN_MAC, Mode.ACCESS_POINT)
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        main.data["topo_graph"] = {"graph": {"is_main": True, "leafs": [{"ip": LEAF_IP, "onlines": 2}]}}
        pushed = [client(10, Connection.WIFI_2_4, parent=LEAF_MAC), client(11, Connection.WIFI_5_0, parent=LEAF_MAC)]

        for _ in range(3):
            await cycle(main, [node(LEAF_MAC, LEAF_IP), *pushed])
            await cycle(leaf, [])

        self.assertEqual(counters(leaf)[const.ATTR_SENSOR_DEVICES], 2)

    async def test_leaf_that_lists_its_clients_under_itself_does_not_grow(self):
        mesh = Mesh()
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE)
        own = [client(10, Connection.WIFI_2_4, parent=LEAF_MAC), client(11, Connection.WIFI_5_0, parent=LEAF_MAC)]

        for _ in range(3):
            await cycle(leaf, own)

        self.assertEqual(counters(leaf)[const.ATTR_SENSOR_DEVICES], 2)

    async def test_force_load_leaf_is_unchanged(self):
        mesh = Mesh()
        leaf = mesh.add(LEAF_IP, LEAF_MAC, Mode.MESH_NODE, is_force_load=True)

        for _ in range(3):
            await cycle(leaf, OWN_CLIENTS)

        # Force load counts through wifi_connect_devices; devicelist never increments it.
        self.assertEqual(counters(leaf)[const.ATTR_SENSOR_DEVICES], 0)

    async def test_gateway_is_unchanged(self):
        mesh = Mesh()
        gateway = mesh.add(MAIN_IP, MAIN_MAC, Mode.DEFAULT)

        for _ in range(3):
            await cycle(gateway, OWN_CLIENTS)

        self.assertEqual(counters(gateway), OWN_COUNTERS)


if __name__ == "__main__":
    unittest.main()
