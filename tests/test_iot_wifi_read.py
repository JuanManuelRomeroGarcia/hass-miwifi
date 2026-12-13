"""Verify the read-only projection and firmware/role gates."""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from custom_components.miwifi.iot_wifi_read import async_read_iot, IotReadError


def router(model="rc01", firmware="1.1.56", main=True):
    return SimpleNamespace(data={"model": model, "device_sw_version": firmware,
                                 "topo_graph": {"graph": {"is_main": main}}},
        luci=SimpleNamespace(get=AsyncMock(return_value={
            "code": 0, "basicInfo": [
                {"ssid": "IoT &amp; test", "ssidHtmlEncode": 1, "encryption": "psk2", "password": "synthetic-secret"},
                {"ssid": "IoT5", "encryption": "psk2", "password": "synthetic-secret"}],
            "advanceInfo": {"enable": 1, "wifi5mode": 1}})))


async def test_iot_read_returns_no_credentials_or_writes():
    updater = router()
    result = await async_read_iot(updater)
    assert result == {"enabled": True, "writable": False, "bands": [
        {"ssid": "IoT & test", "encryption": "psk2"},
        {"ssid": "IoT5", "encryption": "psk2"}]}
    updater.luci.get.assert_awaited_once_with("xqnetwork/get_iotwifi_info", timeout=4)


@pytest.mark.parametrize("model,firmware,main", [
    ("rc06", "1.1.38", True), ("rc01", "1.1.57", True), ("rc01", "1.1.56", False),
])
async def test_iot_unverified_profile_is_never_queried(model, firmware, main):
    updater = router(model, firmware, main)
    with pytest.raises(IotReadError, match="unsupported"):
        await async_read_iot(updater)
    updater.luci.get.assert_not_awaited()


async def test_iot_websocket_requires_admin(hass, hass_ws_client, hass_read_only_user):
    from homeassistant.components import websocket_api
    from custom_components.miwifi.ws_api import websocket_iot_read

    websocket_api.async_register_command(hass, websocket_iot_read)
    token = await hass.auth.async_create_refresh_token(hass_read_only_user, client_id="https://test.example")
    client = await hass_ws_client(hass, hass.auth.async_create_access_token(token))
    await client.send_json({"id": 1, "type": "miwifi/iot_read", "router_mac": "02:00:00:00:00:01"})
    assert (await client.receive_json())["error"]["code"] == "unauthorized"
