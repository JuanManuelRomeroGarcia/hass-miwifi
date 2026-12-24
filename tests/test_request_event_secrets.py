"""The recorder stores the miwifi_luci event, so it must not carry credentials."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.miwifi.const import EVENT_LUCI
from custom_components.miwifi.services import MiWifiRequestServiceCall

SECRET = "synthetic&secret 1"
MODULE = "custom_components.miwifi.services"


async def request(data, response):
    """Call miwifi.request and return the event data and the router call."""
    luci = SimpleNamespace(get=AsyncMock(return_value=response))
    updater = SimpleNamespace(data={}, ip="192.0.2.1", _entry_id="entry", luci=luci)
    events = []
    hass = SimpleNamespace(bus=SimpleNamespace(async_fire=lambda name, value: events.append((name, value))))
    service = MiWifiRequestServiceCall(hass)
    with (
        patch.object(service, "get_updater", return_value=updater),
        patch(f"{MODULE}.dr.async_get"),
        patch(f"{MODULE}.device_registry_rows", return_value=[SimpleNamespace(id="router")]),
        patch(f"{MODULE}.device_config_entry_ids", return_value={"entry"}),
    ):
        await service.async_call_service(SimpleNamespace(data=data))
    (name, event), = events
    assert name == EVENT_LUCI
    return event, luci.get.await_args.args


@pytest.mark.parametrize("key", ["password", "pwd", "pppoe_passwd", "psk", "token", "username"])
async def test_response_credentials_are_masked(key):
    response = {"code": 0, "info": [{"ssid": "test", key: SECRET, "note": f"uses {SECRET}"}]}
    before = copy.deepcopy(response)
    event, _ = await request({"uri": "xqnetwork/wifi_detail_all"}, response)
    assert SECRET not in json.dumps(event)
    assert event["response"]["info"][0] == {"ssid": "test", key: "***", "note": "uses ***"}
    assert response == before


async def test_request_credentials_reach_the_router_but_not_the_event():
    body = {"wifiIndex": 1, "pwd": SECRET}
    event, sent = await request({"uri": "xqnetwork/set_wifi", "body": body}, {"code": 0})
    assert sent == ("xqnetwork/set_wifi", {"wifiIndex": 1, "pwd": SECRET})
    assert event["request"] == {"wifiIndex": 1, "pwd": "***"}


async def test_credentials_in_the_uri_are_masked():
    uri = "xqnetwork/set_wifi?wifiIndex=1&pwd=synthetic-secret"
    event, sent = await request({"uri": uri}, {"code": 0})
    assert sent[0] == uri
    assert event["uri"] == "xqnetwork/set_wifi?wifiIndex=1&pwd=***"


async def test_other_values_are_unchanged():
    response = {"code": 0, "status": 1, "password": "", "list": [{"mac": "00:00:00:00:00:02", "online": True}]}
    event, _ = await request({"uri": "misystem/led", "body": {"on": 1}}, response)
    assert event == {
        "device_id": "router", "type": "response", "uri": "misystem/led",
        "request": {"on": 1}, "response": response,
    }
