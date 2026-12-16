from __future__ import annotations

from typing import Any, List, Optional, Set, Tuple
from urllib.parse import urlsplit
import difflib
import ipaddress
import re

from .php_parser import PhpExpr

# ═══════════════════════════════════════════════════════════════
# VALUE / HOST / VERSION HELPERS
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    """PHP-ish truthiness for config values; None when unknown / dynamic."""
    if isinstance(v, PhpExpr) or v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("1", "true", "yes", "on", "enabled"):
            return True
        if s in ("0", "false", "no", "off", "", "disabled"):
            return False
    return None

def as_int(v: Any) -> Optional[int]:
    if isinstance(v, bool) or isinstance(v, PhpExpr) or v is None:
        return None
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None

def as_list(v: Any) -> List[Any]:
    if isinstance(v, dict):
        return list(v.values())
    if isinstance(v, list):
        return v
    if v is None:
        return []
    return [v]

def host_of(entry: str) -> str:
    e = str(entry).strip()
    if "://" in e:
        e = urlsplit(e).hostname or e
    if e.startswith("[") and "]" in e:
        return e[1:e.index("]")]
    if e.count(":") == 1:
        e = e.split(":", 1)[0]
    return e

def is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(host_of(h))
        return True
    except ValueError:
        return False

def is_local_host(h: str) -> bool:
    h = host_of(h).lower()
    if h in ("localhost", "") or h.startswith("/") or h.endswith(".sock"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False

def cidr_prefix(entry: str) -> Optional[Tuple[int, int]]:
    """(ip version, prefix length) for a CIDR, None if not a network."""
    try:
        net = ipaddress.ip_network(str(entry).strip(), strict=False)
        return net.version, net.prefixlen
    except ValueError:
        return None

def parse_version(v: Any) -> Optional[Tuple[int, ...]]:
    if isinstance(v, (list, tuple)):
        try:
            return tuple(int(x) for x in v)
        except (TypeError, ValueError):
            return None
    m = re.match(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(v or ""))
    if not m:
        return None
    return tuple(int(x) for x in m.groups() if x is not None)

def closest_key(k: str, keys: Set[str]) -> Optional[str]:
    import difflib
    m = difflib.get_close_matches(k, sorted(keys), n=1, cutoff=0.84)
    return m[0] if m and m[0] != k else None

# ══ INSTANCE MODEL ══════════════════════════════════════════════
