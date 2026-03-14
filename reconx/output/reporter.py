from __future__ import annotations

from typing import Any, Dict, List


DEFAULT_WEB_PORTS = {80, 443, 22, 25, 53}


def determine_risk(entry: Dict[str, Any]) -> str:
    has_live = bool(entry.get("ip"))
    cves = entry.get("cves") or []
    exposures = entry.get("exposures") or []
    ports = entry.get("ports") or []

    has_cve = bool(cves)
    has_critical_exposure = any(e.get("severity") == "CRITICAL" for e in exposures)
    has_high_exposure = any(e.get("severity") in {"CRITICAL", "HIGH"} for e in exposures)
    has_non_default_port = any(int(p) not in DEFAULT_WEB_PORTS for p in ports if isinstance(p, int) or str(p).isdigit())

    if has_live and has_cve and has_critical_exposure:
        return "CRITICAL"
    if has_live and (has_cve or has_high_exposure):
        return "HIGH"
    if has_live and has_non_default_port:
        return "MEDIUM"
    return "INFO"


def prioritize_findings(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
    for e in entries:
        e["risk"] = determine_risk(e)
    return sorted(entries, key=lambda e: severity_order.get(e.get("risk", "INFO"), 3))

