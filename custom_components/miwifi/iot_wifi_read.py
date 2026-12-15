"""Read-only IoT configuration; never return passwords or register a writer."""
import asyncio
from html import unescape

from .exceptions import LuciError
from .router_capabilities import profile_for


class IotReadError(Exception):
    """Public, credential-free error."""


def parse_iot(payload):
    if not isinstance(payload, dict) or payload.get("code") != 0:
        raise IotReadError("read_failed")
    basic, advanced = payload.get("basicInfo"), payload.get("advanceInfo")
    if not isinstance(basic, list) or len(basic) != 2 or not isinstance(advanced, dict):
        raise IotReadError("read_failed")
    if advanced.get("enable") not in (0, 1) or advanced.get("wifi5mode") not in (0, 1):
        raise IotReadError("unsupported")
    bands = []
    # Verified RC01 firmware returns 2.4 GHz then 5 GHz.
    for item in basic:
        if not isinstance(item, dict) or any(not isinstance(item.get(key), str)
                                             for key in ("ssid", "encryption", "password")):
            raise IotReadError("read_failed")
        bands.append({"ssid": unescape(item["ssid"]) if item.get("ssidHtmlEncode") in (1, "1") else item["ssid"],
                      "encryption": item["encryption"]})
    return {"enabled": bool(advanced["enable"]), "writable": False, "bands": bands}


async def async_read_iot(updater):
    profile = profile_for(updater.data or {})
    if not profile or not profile.iot_read:
        raise IotReadError("unsupported")
    try:
        payload = await asyncio.wait_for(
            updater.luci.get("xqnetwork/get_iotwifi_info", timeout=4), timeout=4)
    except (Exception, LuciError):
        raise IotReadError("read_failed") from None
    if profile_for(updater.data or {}) != profile:
        raise IotReadError("unsupported")
    return parse_iot(payload)
