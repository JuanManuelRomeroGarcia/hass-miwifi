"""A name chosen by a client must show in a notification as plain text."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.miwifi.notifier import plain_text
from custom_components.miwifi.update import MiWiFiNewDeviceNotifier
from custom_components.miwifi.updater import LuciUpdater


@pytest.mark.parametrize("name", [
    "Alex phone", "ESP_1A2B3C", "Living-room TV (2)", "Телефон_2", "客厅 1.0", "a.b:c",
])
def test_ordinary_names_are_unchanged(name):
    assert plain_text(name) == name


@pytest.mark.parametrize(("name", "expected"), [
    ("[update](http://x.test)", r"\[update\](http:\//x.test)"),
    ("![](https://x.test/a.png)", r"!\[\](https:\//x.test/a.png)"),
    ("<img src=x>", r"\<img src=x\>"),
    ("**bold** _it_ `c` ~~s~~", r"\*\*bold\*\* \_it\_ \`c\` \~\~s\~\~"),
    ("www.x.test", r"www\.x.test"),
    ("me@x.test", r"me\@x.test"),
    ("&lt;b&gt;", r"\&lt;b\&gt;"),
    ("\\[a]", r"\\\[a\]"),
    ("a\n\n# title", "a # title"),
])
def test_markdown_is_escaped(name, expected):
    assert plain_text(name) == expected


@pytest.mark.parametrize("notifier", ["tracker", "updater"])
async def test_new_device_notification(hass, notifier):
    name = "[update](http://x.test)"
    mac = "00:00:00:00:00:02"
    with patch("custom_components.miwifi.notifier.pn.async_create") as create:
        if notifier == "tracker":
            store = SimpleNamespace(async_load=AsyncMock(return_value={}), async_save=AsyncMock())
            await MiWiFiNewDeviceNotifier(hass).async_notify_new_device(
                "r", mac, {"name": name, "ip": "192.168.31.2", "connection": 1}, {"r": store})
        else:
            await LuciUpdater._async_notify_new_device(SimpleNamespace(hass=hass), name, mac)
    message = create.call_args.args[1]
    assert r"\[update\](http:\//x.test)" in message
    assert name not in message
    assert mac in message
