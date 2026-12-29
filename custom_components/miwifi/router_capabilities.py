"""Explicit model, firmware and role profiles for optional router panels."""
from dataclasses import dataclass
import re

from .const import ATTR_DEVICE_MODEL, ATTR_MODEL
from .enum import Mode, Model


@dataclass(frozen=True)
class RouterProfile:
    model: str
    firmware: str
    is_main: bool
    name: str
    reads: tuple[tuple[str, str], ...]
    unified_wifi: bool = True
    iot_read: bool = False


COMMON_READS = (
    ("port_map", "misystem/get_ps_map"),
    ("mesh_backhaul_preference", "misystem/get_mesh_bh_mode"),
    ("wps_info", "xqnetwork/get_wps_info"),
    ("nfc_info", "xqnetwork/get_nfc_info"),
)

# Extend only after reviewing evidence for the exact model, firmware and role.
PROFILES = (
    RouterProfile("rc01", "1.1.56", True, "BE10000", COMMON_READS + (
        ("thermal_control", "misystem/get_temp_control"),
        ("multiwan_basic", "xqnetwork/get_multiwan_basic_info"),
    ), iot_read=True),
    RouterProfile("rc06", "1.1.38", False, "BE7000", COMMON_READS + (
        ("mesh_steering", "xqnetwork/get_aimesh_config"),
    )),
)


def profile_for(data: dict) -> RouterProfile | None:
    model = str(data.get("model") or str(data.get("device_model", "")).split(".")[-1]).strip().lower()
    firmware = str(data.get("device_sw_version") or "").strip()
    topology = data.get("topo_graph")
    graph = topology.get("graph") if isinstance(topology, dict) else None
    if not isinstance(graph, dict) or "_reason" in topology or topology.get("code", 0) != 0:
        return None
    main = graph.get("is_main")
    if "is_main" not in graph:
        # The updater removes is_main on non-roots. Its resolved Mesh mode
        # distinguishes a leaf from a standalone AP or an undecided router.
        if graph.get("is_main_auto") is not False or data.get("mode") not in (
            Mode.MESH_NODE, Mode.MESH_LEAF, Mode.MESH,
        ):
            return None
        main = False
    if main is False and graph.get("is_main_auto", False) is not False:
        return None
    for profile in PROFILES:
        if (model == profile.model and main is profile.is_main
                and re.match(r"^" + re.escape(profile.firmware) + r"(?:\s|\(|$)", firmware)):
            return profile
    return None


def public_capabilities(data: dict) -> dict:
    profile = profile_for(data)
    if profile is None:
        return {}
    return {"model": profile.model, "model_name": profile.name,
            "router_specific": True, "unified_wifi": profile.unified_wifi,
            "iot_read": profile.iot_read,
            "thermal": any(key == "thermal_control" for key, _ in profile.reads)}


def has_dedicated_iot_wifi(data: dict) -> bool:
    """Return True for firmwares with dedicated IoT WiFi."""
    features = data.get("features", {})
    wifi_features = features.get("wifi", {}) if isinstance(features, dict) else {}

    if isinstance(wifi_features, dict) and str(wifi_features.get("iot_dev", "0")) == "1":
        return True

    model_enum = data.get(ATTR_MODEL)
    model_str = str(data.get(ATTR_DEVICE_MODEL) or "").strip().lower()

    return (
        model_enum in (Model.RC01, Model.RC06)
        or "rc01" in model_str
        or "rc06" in model_str
        or "be10000" in model_str
        or "be7000" in model_str
    )


def panel_attributes(data: dict) -> dict:
    """Project router metadata on both initial and refreshed HA states."""
    attributes = {"dedicated_iot_wifi": has_dedicated_iot_wifi(data)}
    capabilities = public_capabilities(data)
    if not capabilities:
        return attributes
    attributes["router_capabilities"] = capabilities
    unified = data.get("dual_band")
    if capabilities["unified_wifi"] and isinstance(unified, bool):
        attributes["wifi_unified"] = unified
    return attributes
