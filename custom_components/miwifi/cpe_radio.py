"""Decode the CB0401V2 radio metrics from the current mobile network reply."""

from math import isfinite

_LTE_METRICS = {
    "mobile_rsrp_lte": "rsrp",
    "mobile_snr_lte": "snr",
    "mobile_rsrq_lte": "rsrq",
}


def _read_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        number = float(value)
    except (ValueError, OverflowError):
        return None
    return number if isfinite(number) else None


def parse_mobile_radio_quality(response: object) -> dict[str, float | None]:
    """Get fresh, finite readings; never infer a radio from numeric fields alone."""
    readings = dict.fromkeys((*_LTE_METRICS, "mobile_rsrq_5g"))
    if not isinstance(response, dict):
        return readings
    code = response.get("code")
    if type(code) not in (int, str) or code not in (0, "0"):
        return readings
    info = response.get("info")
    if not isinstance(info, dict):
        return readings
    link = info.get("linktype")
    words = link.upper().replace("-", " ").replace("_", " ").split() if isinstance(link, str) else []
    if not words:
        return readings
    technology = words[0].rstrip("+")
    has_5g = technology in ("5G", "NR")
    if technology in ("LTE", "4G") or (has_5g and "NSA" in words[1:]):
        for key, field in _LTE_METRICS.items():
            readings[key] = _read_number(info.get(field))
    if has_5g:
        readings["mobile_rsrq_5g"] = _read_number(info.get("rsrq_5g"))
    return readings
