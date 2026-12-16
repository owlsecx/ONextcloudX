from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# SEVERITY & CATEGORIES
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "core":     "Core / Debug / Maintenance",
    "domains":  "Trusted Domains, Proxies & HTTPS",
    "auth":     "Authentication, Sessions & Brute-force",
    "secrets":  "Secrets in Configuration",
    "database": "Database Backend",
    "datadir":  "Data Directory Placement & Permissions",
    "logging":  "Logging",
    "network":  "Outbound Requests / SSRF / App Store",
    "sharing":  "Sharing Policy",
    "cache":    "Caching, Locking & Redis",
    "mail":     "Mail / SMTP",
    "apps":     "Apps & Integrity",
    "webroot":  "Webroot .htaccess / .user.ini",
    "perms":    "File Permissions",
    "version":  "Version & Lifecycle",
    "parser":   "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {"nextcloud": "Nextcloud", "owncloud": "ownCloud"}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

# ══ RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping) ════
