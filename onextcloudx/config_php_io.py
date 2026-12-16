from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import json
import re

from .knowledge_base import _SECRET_KEYS, _SECRET_KEY_RE
from .php_parser import PhpConfigParser, php_tokenize

# ═══════════════════════════════════════════════════════════════
# config.php / occ / app-list READERS
# ═══════════════════════════════════════════════════════════════


def parse_config_php(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, str, int]],
                                         List[Tuple[str, int]]]:
    """Return (data, key→line, dynamic expressions, suspicious calls). Raises ParseError."""
    p = PhpConfigParser(php_tokenize(text))
    p.parse()
    return p.data, p.lines, p.dynamic, p.suspicious

# ══ OCC EXPORT PARSERS ══════════════════════════════════════════

_OCC_MASK = "***REMOVED SENSITIVE VALUE***"

def parse_occ_config(text: str) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
    """occ config:list [--private] [--output=json] → (system, apps)."""
    s = text.strip()
    # occ may print warnings before the JSON body
    j = s.find("{")
    if j > 0:
        s = s[j:]
    data = json.loads(s)
    if not isinstance(data, dict):
        raise ValueError("occ config export is not a JSON object")
    system = data.get("system") if isinstance(data.get("system"), dict) else {}
    apps = data.get("apps") if isinstance(data.get("apps"), dict) else {}
    if not system and not apps and "trusted_domains" in data:
        system = data   # occ config:list system
    apps2: Dict[str, Dict[str, Any]] = {}
    for k, v in apps.items():
        if isinstance(v, dict):
            apps2[str(k)] = {str(a): b for a, b in v.items()}
    return system, apps2

def occ_has_plain_secrets(system: Dict[str, Any], apps: Dict[str, Dict[str, Any]]) -> List[str]:
    out: List[str] = []

    def walk(obj: Any, path: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, path + "." + str(k) if path else str(k))
        elif isinstance(obj, list):
            for v in obj:
                walk(v, path)
        elif isinstance(obj, str) and obj and obj != _OCC_MASK:
            leaf = path.rsplit(".", 1)[-1]
            if leaf in _SECRET_KEYS or (_SECRET_KEY_RE.search(leaf) and len(obj) >= 6
                                        and not re.fullmatch(r"(yes|no|true|false|\d+)", obj)):
                out.append(path)
    walk(system, "system")
    walk(apps, "apps")
    return out

def parse_app_list(text: str) -> Tuple[Dict[str, str], Dict[str, str]]:
    """occ app:list as JSON ({"enabled":{...},"disabled":{...}}) or the default text layout."""
    s = text.strip()
    if s.startswith("{") or ("{" in s and s.rstrip().endswith("}")):
        data = json.loads(s[s.find("{"):])
        en = data.get("enabled") or {}
        dis = data.get("disabled") or {}
        if isinstance(en, list):
            en = {str(a): "" for a in en}
        if isinstance(dis, list):
            dis = {str(a): "" for a in dis}
        return {str(k): str(v) for k, v in en.items()}, {str(k): str(v) for k, v in dis.items()}
    en2: Dict[str, str] = {}
    dis2: Dict[str, str] = {}
    cur: Optional[Dict[str, str]] = None
    for ln in s.splitlines():
        t = ln.strip()
        if t.lower().startswith("enabled"):
            cur = en2
            continue
        if t.lower().startswith("disabled"):
            cur = dis2
            continue
        m = re.match(r"^-\s*([A-Za-z0-9_.\-]+)\s*(?::\s*(.*))?$", t)
        if m and cur is not None:
            cur[m.group(1)] = (m.group(2) or "").strip()
    if not en2 and not dis2:
        raise ValueError("unrecognised occ app:list format")
    return en2, dis2

# ══ VALUE HELPERS ═══════════════════════════════════════════════
