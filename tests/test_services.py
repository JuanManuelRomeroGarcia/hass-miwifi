"""Tests for the miwifi component."""

# pylint: disable=no-member,too-many-statements,protected-access,too-many-lines,line-too-long

from __future__ import annotations

import json
import logging
from unittest.mock import AsyncMock, patch

import pytest
import voluptuous as vol
from homeassistant.components.automation import DOMAIN as AUTOMATION_DOMAIN
from homeassistant.const import CONF_DEVICE_ID
from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import Unauthorized
from homeassistant.helpers import device_registry as dr
from homeassistant.setup import async_setup_component
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_mock_service,
    load_fixture,
)
from pytest_httpx import HTTPXMock

from custom_components.miwifi.const import (
    ATTR_DEVICE_MAC_ADDRESS,
    CONF_BODY,
    CONF_REQUEST,
    CONF_RESPONSE,
    CONF_URI,
    DOMAIN,
    EVENT_TYPE_RESPONSE,
    SERVICE_CALC_PASSWD,
    SERVICE_REQUEST,
    UPDATER,
)
from custom_components.miwifi.updater import LuciUpdater
from tests.setup import MOCK_IP_ADDRESS, async_mock_luci_client, async_setup, get_url

_LOGGER = logging.getLogger(__name__)


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable custom integrations"""

    yield


@pytest.fixture
def calls(hass):
    """Track calls to a mock service."""
    return async_mock_service(hass, "test", "automation")


@pytest.mark.asyncio
async def setup_automation(hass, device_id, trigger_type):
    """Set up an automation trigger for testing triggering."""

    return await async_setup_component(
        hass,
        AUTOMATION_DOMAIN,
        {
            AUTOMATION_DOMAIN: [
                {
                    "trigger": {
                        "platform": "device",
                        "domain": DOMAIN,
                        "device_id": device_id,
                        "type": trigger_type,
                    },
                    "action": {
                        "service": "test.automation",
                        "data": "{{ trigger.event.data }}",
                    },
                },
            ]
        },
    )


@pytest.mark.asyncio
async def test_calc_passwd(hass: HomeAssistant, hass_read_only_user) -> None:
    """Test calc passwd.

    :param hass: HomeAssistant
    """

    with patch(
        "custom_components.miwifi.updater.LuciClient"
    ) as mock_luci_client, patch(
        "custom_components.miwifi.updater.async_dispatcher_send"
    ), patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ), patch(
        "homeassistant.components.persistent_notification.async_create"
    ) as mock_notification:


        await async_mock_luci_client(mock_luci_client)

        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)

        updater: LuciUpdater = hass.data[DOMAIN][config_entry.entry_id][UPDATER]
        device_identifier: str = updater.data.get(ATTR_DEVICE_MAC_ADDRESS, updater.ip)
        device: dr.DeviceEntry | None = dr.async_get(hass).async_get_device_by_connection((dr.CONNECTION_NETWORK_MAC, device_identifier), config_entry.entry_id)

        assert device is not None

        response = await hass.services.async_call(
            DOMAIN,
            SERVICE_CALC_PASSWD,
            target={CONF_DEVICE_ID: [device.id]},
            blocking=True,
            return_response=True,
        )

        assert response == {"password": "0f2d9073"}
        # Every user can read a notification, administrator or not.
        assert "0f2d9073" not in str(mock_notification.call_args_list)

        with pytest.raises(Unauthorized):
            await hass.services.async_call(
                DOMAIN,
                SERVICE_CALC_PASSWD,
                target={CONF_DEVICE_ID: [device.id]},
                blocking=True,
                return_response=True,
                context=Context(user_id=hass_read_only_user.id),
            )


@pytest.mark.asyncio
async def test_calc_passwd_not_found_device(hass: HomeAssistant) -> None:
    """Test calc passwd not found device.

    :param hass: HomeAssistant
    """

    with patch(
        "custom_components.miwifi.updater.LuciClient"
    ) as mock_luci_client, patch(
        "custom_components.miwifi.updater.async_dispatcher_send"
    ), patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ):


        await async_mock_luci_client(mock_luci_client)

        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)

        with pytest.raises(vol.Invalid) as error:
            await hass.services.async_call(
                DOMAIN,
                SERVICE_CALC_PASSWD,
                target={CONF_DEVICE_ID: ["test"]},
                blocking=True,
                return_response=True,
            )

        assert str(error.value) == "Device test not found."


@pytest.mark.asyncio
async def test_calc_passwd_unsupported_device(hass: HomeAssistant) -> None:
    """Test calc passwd unsupported device.

    :param hass: HomeAssistant
    """

    with patch(
        "custom_components.miwifi.updater.LuciClient"
    ) as mock_luci_client, patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ):


        await async_mock_luci_client(mock_luci_client)

        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)

        device_identifier: str = "00:00:00:00:00:01"
        registry: dr.DeviceRegistry = dr.async_get(hass)
        device: dr.DeviceEntry | None = registry.async_get_device_by_connection((dr.CONNECTION_NETWORK_MAC, device_identifier), config_entry.entry_id)

        assert device is not None

        with pytest.raises(vol.Invalid) as error:
            await hass.services.async_call(
                DOMAIN,
                SERVICE_CALC_PASSWD,
                target={CONF_DEVICE_ID: [device.id]},
                blocking=True,
                return_response=True,
            )

        assert (
            str(error.value)
            == f"Device {device.id} does not support the called service. Choose a router with MiWifi support."
        )


@pytest.mark.asyncio
async def test_calc_passwd_unsupported_device_with_integration(
    hass: HomeAssistant,
) -> None:
    """Test calc passwd unsupported device.

    :param hass: HomeAssistant
    """

    with patch(
        "custom_components.miwifi.updater.LuciClient"
    ) as mock_luci_client, patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ):


        await async_mock_luci_client(mock_luci_client)

        mock_luci_client.return_value.status = AsyncMock(
            return_value=json.loads(load_fixture("status_without_version_data.json"))
        )

        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)

        updater: LuciUpdater = hass.data[DOMAIN][config_entry.entry_id][UPDATER]
        device_identifier: str = updater.data.get(ATTR_DEVICE_MAC_ADDRESS, updater.ip)
        device: dr.DeviceEntry | None = dr.async_get(hass).async_get_device_by_connection((dr.CONNECTION_NETWORK_MAC, device_identifier), config_entry.entry_id)

        assert device is not None

        with pytest.raises(vol.Invalid) as error:
            await hass.services.async_call(
                DOMAIN,
                SERVICE_CALC_PASSWD,
                target={CONF_DEVICE_ID: [device.id]},
                blocking=True,
                return_response=True,
            )

        assert (
            str(error.value)
            == f"Integration with ip address: {MOCK_IP_ADDRESS} does not support this service."
        )


@pytest.mark.asyncio
async def test_request(
    hass: HomeAssistant,
    httpx_mock: HTTPXMock,
    calls,  # pylint: disable=redefined-outer-name
) -> None:
    """Test request.

    :param hass: HomeAssistant
    :param httpx_mock: HTTPXMock
    :param calls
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
    httpx_mock.add_response(
        text=load_fixture("led_data.json"),
        method="GET",
        url=get_url("misystem/led", {"on": 1}),
        is_reusable=True,
    )

    with patch("custom_components.miwifi.updater.async_dispatcher_send"), patch(
        "custom_components.miwifi.async_start_discovery", return_value=None
    ), patch(
        "custom_components.miwifi.updater.asyncio.sleep", return_value=None
    ):


        setup_data: list = await async_setup(hass)

        config_entry: MockConfigEntry = setup_data[1]

        assert await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done(wait_background_tasks=True)

        updater: LuciUpdater = hass.data[DOMAIN][config_entry.entry_id][UPDATER]
        device_identifier: str = updater.data.get(ATTR_DEVICE_MAC_ADDRESS, updater.ip)
        device: dr.DeviceEntry | None = dr.async_get(hass).async_get_device_by_connection((dr.CONNECTION_NETWORK_MAC, device_identifier), config_entry.entry_id)

        assert device is not None

        assert await setup_automation(hass, device.id, EVENT_TYPE_RESPONSE)
        # Automations attach their triggers when HA starts, not just when the
        # automation component has finished loading.
        await hass.async_start()
        await hass.async_block_till_done(wait_background_tasks=True)

        await hass.services.async_call(
            DOMAIN,
            SERVICE_REQUEST,
            {
                CONF_URI: "misystem/led",
                CONF_BODY: {"on": 1},
            },
            target={CONF_DEVICE_ID: [device.id]},
            blocking=True,
        )
        await hass.async_block_till_done(wait_background_tasks=True)

        assert len(calls) == 1

        event_data: dict = calls[0].data

        assert event_data["device_id"] == device.id
        assert event_data[CONF_REQUEST] == {"on": 1}
        assert event_data[CONF_RESPONSE] == {"code": 0, "status": 1}
        assert event_data[CONF_URI] == "misystem/led"
