from __future__ import annotations

from typing import Any, Dict, List, Optional
import math
import re

from .config import CONFIG
from .knowledge_base import _COMMON_PASSWORDS, _SECRET_KEY_RE
from .php_parser import PhpExpr

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING / STRENGTH
# ═══════════════════════════════════════════════════════════════


_SEEN_SECRETS: List[str] = []

def mask_secret(s: Any) -> str:
    """Mask a secret value; never returns more than 2+2 characters of it."""
    if CONFIG.get("show_secrets"):
        return str(s)
    v = str(s or "")
    if not v:
        return "<empty>"
    if len(v) <= 6:
        return "*" * len(v)
    return v[:2] + "*" * min(12, len(v) - 4) + v[-2:] + " (" + str(len(v)) + " chars)"

def is_dynamic(v: Any) -> bool:
    return isinstance(v, PhpExpr)

def entropy_bits(s: str) -> float:
    """Shannon entropy per character × length (total bits estimate)."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    h = -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())
    return h * len(s)

def secret_weakness(v: str, min_len: int) -> Optional[str]:
    """Return a human reason if a secret is weak, else None."""
    if v is None or v == "":
        return "empty"
    low = v.lower()
    if low in _COMMON_PASSWORDS or re.sub(r"[\d!@#$%^&*._-]+$", "", low) in _COMMON_PASSWORDS:
        return "dictionary / default value"
    if len(v) < min_len:
        return "length " + str(len(v)) + " < " + str(min_len)
    if len(set(v)) <= 4:
        return "only " + str(len(set(v))) + " distinct characters"
    if entropy_bits(v) < min(128.0, 3.0 * min_len):
        return "low entropy (" + str(int(entropy_bits(v))) + " bits)"
    return None

def remember_secret(v: Any) -> None:
    if isinstance(v, str) and len(v) >= 6 and v not in _SEEN_SECRETS:
        _SEEN_SECRETS.append(v)

def mask_tree(obj: Any, key: str = "") -> Any:
    """Return a deep copy with secret-looking values masked (used for summaries / JSON export)."""
    if isinstance(obj, dict):
        return {k: mask_tree(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_tree(v, key) for v in obj]
    if isinstance(obj, PhpExpr):
        return str(obj)
    if key and _SECRET_KEY_RE.search(key) and isinstance(obj, str) and obj and obj not in ("***REMOVED SENSITIVE VALUE***",):
        remember_secret(obj)
        return mask_secret(obj)
    return obj
