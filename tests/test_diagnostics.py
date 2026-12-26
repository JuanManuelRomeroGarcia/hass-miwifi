"""Tests for the miwifi component."""

# pylint: disable=no-member,too-many-statements,protected-access,too-many-lines

from __future__ import annotations

import logging
import re
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry, load_fixture
from pytest_httpx import HTTPXMock

from custom_components.miwifi.const import DOMAIN, UPDATER
from custom_components.miwifi.diagnostics import (
    TO_REDACT,
    async_get_config_entry_diagnostics,
)
from custom_components.miwifi.updater import LuciUpdater
from tests.setup import async_setup, get_url

_LOGGER = logging.getLogger(__name__)

# The aliases DumpRedactor gives to names, MACs, IPv4 and IPv6 addresses.
ALIAS = re.compile(
    r"name_\d+|02:FE(:[0-9A-F]{2}){4}|198\.1[89]\.\d+\.\d+|2001:db8:ffff::[0-9a-f:]*"
)


def assert_only_identifiers_aliased(actual, expected) -> None:
    """Check that nothing but an identifier's alias differs from the source."""

    if isinstance(expected, dict):
        assert len(actual) == len(expected)
        for (key, value), (source_key, source) in zip(actual.items(), expected.items()):
            assert key == source_key or ALIAS.fullmatch(key)
            assert_only_identifiers_aliased(value, source)
    elif isinstance(expected, (list, tuple)):
        assert len(actual) == len(expected)
        for value, source in zip(actual, expected):
            assert_only_identifiers_aliased(value, source)
    else:
        assert actual == expected or ALIAS.fullmatch(actual)


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable custom integrations"""

    yield


@pytest.mark.asyncio
async def test_init(hass: HomeAssistant, httpx_mock: HTTPXMock) -> None:
    """Test init.

    :param hass: HomeAssistant
    """

    httpx_mock.add_response(text=load_fixture("login_data.json"), method="POST")
    # Capability detection repeats read-only polling endpoints and probes these.
    for endpoint in ("misystem/qos_info", "xqsystem/flash_permission"):
        httpx_mock.add_response(
            json={"code": 0}, method="GET", url=get_url(endpoint),
            is_reusable=True,
        )
    for endpoint in ("xqnetwork/portforward", "xqsystem/portforward"):
        httpx_mock.add_response(
            status_code=404, text="not found", method="GET",
            url=get_url(endpoint, {"ftype": 1}), is_reusable=True,
        )

    httpx_mock.add_response(
        json={"code": 0, "list": []}, method="GET",
        url=get_url("xqnetwork/wifi_macfilter_info"), is_optional=True, is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("topo_graph_data.json"), method="GET",
        url=get_url("misystem/topo_graph", use_stok=False), is_optional=True, is_reusable=True,
    )
    httpx_mock.add_response(
        json={"code": 0, "netmode": 0}, method="GET",
        url=get_url("xqnetwork/get_netmode"), is_optional=True, is_reusable=True,
    )
    httpx_mock.add_response(
        json={"code": 0}, method="GET",
        url=f"http://192.168.31.1/cgi-bin/luci/;stok=**REDACTED**/web/logout",
        is_optional=True, is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("init_info_data.json"),
        method="GET",
        url=get_url("xqsystem/init_info"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("status_data.json"),
        method="GET",
        url=get_url("misystem/status"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("mode_data.json"),
        method="GET",
        url=get_url("xqnetwork/mode"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("wifi_detail_all_data.json"),
        method="GET",
        url=get_url("xqnetwork/wifi_detail_all"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("wifi_diag_detail_all_data.json"),
        method="GET",
        url=get_url("xqnetwork/wifi_diag_detail_all"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("vpn_status_data.json"),
        method="GET",
        url=get_url("xqsystem/vpn_status"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("avaliable_channels_2g_data.json"),
        method="GET",
        url=get_url("xqnetwork/avaliable_channels", {"wifiIndex": 1}),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("avaliable_channels_5g_data.json"),
        method="GET",
        url=get_url("xqnetwork/avaliable_channels", {"wifiIndex": 2}),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("wan_info_data.json"),
        method="GET",
        url=get_url("xqnetwork/wan_info"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("led_data.json"),
        method="GET",
        url=get_url("misystem/led", {}),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("device_list_data.json"),
        method="GET",
        url=get_url("misystem/devicelist"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        json={"code": 0, "devices": []}, method="GET",
        url=get_url("misystem/device_list"), is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("wifi_connect_devices_data.json"),
        method="GET",
        url=get_url("xqnetwork/wifi_connect_devices"),
        is_reusable=True,
    )
    httpx_mock.add_response(
        text=load_fixture("rom_update_data.json"),
        method="GET",
        url=get_url("xqsystem/check_rom_update"),
        is_reusable=True,
    )

    with patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ):


        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()

        updater: LuciUpdater = hass.data[DOMAIN][config_entry.entry_id][UPDATER]

        assert updater.last_update_success

        diagnostics_data: dict = await async_get_config_entry_diagnostics(
            hass, config_entry
        )

        assert_only_identifiers_aliased(
            diagnostics_data["config_entry"],
            async_redact_data(config_entry.as_dict(), TO_REDACT),
        )
        assert_only_identifiers_aliased(
            diagnostics_data["data"], async_redact_data(updater.data, TO_REDACT)
        )
        assert diagnostics_data["devices"]
        assert_only_identifiers_aliased(
            diagnostics_data["devices"], async_redact_data(updater.devices, TO_REDACT)
        )
        assert_only_identifiers_aliased(
            diagnostics_data["requests"],
            async_redact_data(updater.luci.diagnostics, TO_REDACT),
        )
