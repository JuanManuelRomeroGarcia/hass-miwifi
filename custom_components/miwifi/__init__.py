"""Initialize the MiWiFi integration."""

from __future__ import annotations

import asyncio
import logging

import voluptuous as vol

from .http import async_register_http_views
from homeassistant.config_entries import ConfigEntry
from homeassistant.components import websocket_api
from homeassistant.const import (
    CONF_IP_ADDRESS,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_TIMEOUT,
    EVENT_HOMEASSISTANT_STOP,
)
from homeassistant.core import (
    CALLBACK_TYPE,
    Event,
    HomeAssistant,
    ServiceCall,
    SupportsResponse,
)
from homeassistant.exceptions import PlatformNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.service import async_register_admin_service

from .const import (
    CONF_ACTIVITY_DAYS,
    CONF_ENCRYPTION_ALGORITHM,
    CONF_IS_FORCE_LOAD,
    CONF_IS_AP_MODE,
    CONF_ENABLE_PANEL,
    CONF_PROTOCOL,
    CONF_WAN_SPEED_UNIT,
    CONF_LOG_LEVEL,
    DEFAULT_ACTIVITY_DAYS,
    DEFAULT_IS_AP_MODE,
    DEFAULT_PROTOCOL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_SLEEP,
    DEFAULT_TIMEOUT,
    DEVICE_SENSORS_MESH,
    DOMAIN,
    LOG_LEVEL_OPTIONS,
    OPTION_IS_FROM_FLOW,
    PLATFORMS,
    UPDATE_LISTENER,
    UPDATER,
    WAN_SPEED_UNIT_OPTIONS,
)
from .logger import _LOGGER
from . import ws_api
from .discovery import async_start_discovery
from .enum import EncryptionAlgorithm
from .helper import (
    get_config_value,
    get_store,
    get_global_log_level,
    set_global_log_level,
    get_global_panel_state,
    set_global_panel_state,

)
from .auto_purge import schedule_auto_purge, cancel_auto_purge
from .services import SERVICES
from .sensor import _device_sensors_enabled
from .updater import LuciUpdater
from .ownership_containment import invalidate_entry
from .frontend import (
    async_register_panel,
    async_remove_miwifi_panel,
    read_local_version,
)


CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

APPLY_CONFIG_SCHEMA = vol.Schema(
    {
        vol.Optional("log_level"): vol.In(LOG_LEVEL_OPTIONS),
        vol.Optional("speed_unit"): vol.In(WAN_SPEED_UNIT_OPTIONS),
        vol.Optional("panel_active"): cv.boolean,
    }
)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Initialize domain level services."""
    
    from .logger import async_init_log_handlers
    await async_init_log_handlers(hass) 

    async def handle_apply_config(service_call: ServiceCall) -> None:
        data = service_call.data
        log_level = data.get("log_level")
        speed_unit = data.get("speed_unit")
        panel_active = data.get("panel_active")

        
        if log_level:
            await set_global_log_level(hass, log_level)
        if panel_active is not None:
            await set_global_panel_state(hass, panel_active)

        
        for entry in hass.config_entries.async_entries(DOMAIN):
            new_options = {**entry.options}
            if log_level:
                new_options[CONF_LOG_LEVEL] = log_level
            if speed_unit:
                new_options[CONF_WAN_SPEED_UNIT] = speed_unit
            if panel_active is not None:
                new_options[CONF_ENABLE_PANEL] = panel_active
            hass.config_entries.async_update_entry(entry, options=new_options)


        await asyncio.gather(*[
            hass.config_entries.async_reload(entry.entry_id)
            for entry in hass.config_entries.async_entries(DOMAIN)
        ])

    if not hass.services.has_service(DOMAIN, "apply_config"):
        async_register_admin_service(
            hass, DOMAIN, "apply_config", handle_apply_config, schema=APPLY_CONFIG_SCHEMA
        )
        
    # 📡 Websocket command for downloading logs
    websocket_api.async_register_command(hass, ws_api.handle_get_download_url)
    websocket_api.async_register_command(hass, ws_api.websocket_get_wifis)
    websocket_api.async_register_command(hass, ws_api.websocket_get_mac_replacement)
    websocket_api.async_register_command(hass, ws_api.websocket_dhcp_routers)
    websocket_api.async_register_command(hass, ws_api.websocket_dhcp_read)
    websocket_api.async_register_command(hass, ws_api.websocket_dhcp_write)
    websocket_api.async_register_command(hass, ws_api.websocket_router_specific)
    websocket_api.async_register_command(hass, ws_api.websocket_router_wifi_state)
    websocket_api.async_register_command(hass, ws_api.websocket_iot_read)

    # Remove exports left by older releases even if a router entry cannot load.
    await async_register_http_views(hass)

    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    async_start_discovery(hass)

    # Config level log
    log_level = await get_global_log_level(hass)
    _LOGGER.setLevel(getattr(logging, log_level.upper(), logging.WARNING))

    # Config panel Frontend
    try:
        panel_enabled = await get_global_panel_state(hass)
        if panel_enabled:
            local_version = await read_local_version(hass)
            await async_register_panel(hass, local_version)


        else:
            await async_remove_miwifi_panel(hass)
    except Exception as e:
        await hass.async_add_executor_job(_LOGGER.warning, f"[MiWiFi] Error managing the panel: {e}")


    is_new = get_config_value(entry, OPTION_IS_FROM_FLOW, False)
    if is_new:
        hass.config_entries.async_update_entry(entry, data=entry.data, options={})

    _ip = get_config_value(entry, CONF_IP_ADDRESS)

    _updater = LuciUpdater(
        hass,
        _ip,
        get_config_value(entry, CONF_PASSWORD),
        get_config_value(entry, CONF_ENCRYPTION_ALGORITHM, EncryptionAlgorithm.SHA1),
        get_config_value(entry, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL),
        get_config_value(entry, CONF_TIMEOUT, DEFAULT_TIMEOUT),
        get_config_value(entry, CONF_IS_FORCE_LOAD, False),
        get_config_value(entry, CONF_ACTIVITY_DAYS, DEFAULT_ACTIVITY_DAYS),
        get_store(hass, _ip),
        entry_id=entry.entry_id,
        protocol=get_config_value(entry, CONF_PROTOCOL, DEFAULT_PROTOCOL),
        config_entry=entry,
        is_ap_mode=get_config_value(entry, CONF_IS_AP_MODE, DEFAULT_IS_AP_MODE),
    )

    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = {
        CONF_IP_ADDRESS: _ip,
        UPDATER: _updater,
    }
    hass.data[DOMAIN][DEVICE_SENSORS_MESH] = _device_sensors_enabled(hass)
    hass.data[DOMAIN][entry.entry_id][UPDATE_LISTENER] = entry.add_update_listener(
        async_update_options
    )

    await _updater.async_config_entry_first_refresh()
    if not _updater.last_update_success:
        if _updater.last_exception is not None:
            raise PlatformNotReady from _updater.last_exception
        raise PlatformNotReady

    if not is_new:
        await asyncio.sleep(DEFAULT_SLEEP)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    
    async def async_stop(event: Event) -> None:
        invalidate_entry(hass, entry.entry_id)
        cancel_auto_purge(hass, entry.entry_id)
        await _updater.async_stop()

    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, async_stop)

    for service_name, service in SERVICES:
        if not hass.services.has_service(DOMAIN, service_name):
            async_register_admin_service(
                hass,
                DOMAIN,
                service_name,
                service(hass).async_call_service,
                service.schema,
                getattr(service, "supports_response", SupportsResponse.NONE),
            )
    # Program auto-purge
    schedule_auto_purge(hass, entry, kickoff=True)

    return True


async def async_update_options(hass: HomeAssistant, entry: ConfigEntry) -> None:
    if entry.entry_id not in hass.data.get(DOMAIN, {}):
        return

    invalidate_entry(hass, entry.entry_id)

    try:
        panel_enabled = await get_global_panel_state(hass)
        if panel_enabled:
            local_version = await read_local_version(hass)
            await async_register_panel(hass, local_version)


        else:
            await async_remove_miwifi_panel(hass)
    except Exception as e:
         await hass.async_add_executor_job(_LOGGER.warning, f"[MiWiFi] Error managing the panel: {e}")

    # Most options belong to one node, so only its entry is reloaded. Reloading
    # every entry here made one save reload the whole mesh, once more for each
    # entry whose options changed with it.
    # Client sensors are the exception: they are mesh-wide (on when any entry
    # enables them), so a change of that value reloads every entry.
    domain_data = hass.data.setdefault(DOMAIN, {})
    device_sensors = _device_sensors_enabled(hass)
    mesh_changed = domain_data.get(DEVICE_SENSORS_MESH, device_sensors) != device_sensors
    domain_data[DEVICE_SENSORS_MESH] = device_sensors

    entries = hass.config_entries.async_entries(DOMAIN) if mesh_changed else [entry]
    await asyncio.gather(*[
        hass.config_entries.async_reload(e.entry_id) for e in entries
    ])


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    invalidate_entry(hass, entry.entry_id)
    cancel_auto_purge(hass, entry.entry_id)
    
    if is_unload := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        _updater = hass.data[DOMAIN][entry.entry_id][UPDATER]
        await _updater.async_stop()
        _update_listener: CALLBACK_TYPE = hass.data[DOMAIN][entry.entry_id][UPDATE_LISTENER]
        _update_listener()
        hass.data[DOMAIN].pop(entry.entry_id)
        invalidate_entry(hass, entry.entry_id)
        
        others = [e for e in hass.config_entries.async_entries(DOMAIN) if e.entry_id in hass.data.get(DOMAIN, {})]
        if others:
            schedule_auto_purge(hass, others[0], kickoff=False)
        else:
            await async_remove_miwifi_panel(hass)
    else:
        invalidate_entry(hass, entry.entry_id)
    return is_unload


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    cancel_auto_purge(hass, entry.entry_id)

    data_dom = hass.data.get(DOMAIN) or {}
    entry_data = data_dom.get(entry.entry_id)
    if entry_data:
        _updater = entry_data.get(UPDATER)
        if _updater:
            await _updater.async_stop(clean_store=True)
        
        data_dom.pop(entry.entry_id, None)
    else:
        # HA unloads the entry before removing it. Its runtime data may already
        # be gone, but the per-router history must still be removed.
        if ip := entry.data.get(CONF_IP_ADDRESS):
            await get_store(hass, ip).async_remove()
