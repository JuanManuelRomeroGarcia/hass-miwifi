"""Explicit model, firmware and role profiles for optional router panels."""
from dataclasses import dataclass
import re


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
    if not isinstance(graph, dict):
        return None
    for profile in PROFILES:
        if (model == profile.model and graph.get("is_main") is profile.is_main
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
