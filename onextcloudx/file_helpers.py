from __future__ import annotations

from pathlib import Path
from typing import Optional
import os
import stat

# ═══════════════════════════════════════════════════════════════
# FILE HELPERS
# ═══════════════════════════════════════════════════════════════


def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def _bits(p: Path, mask: int) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & mask)

def is_inside(child: str, parent: str) -> bool:
    """Lexical containment test on normalised absolute paths (no symlink resolution needed)."""
    if not child or not parent:
        return False
    c = os.path.normpath(child)
    p = os.path.normpath(parent)
    return c == p or c.startswith(p.rstrip("/") + "/")

# ══ SECRET HANDLING ═════════════════════════════════════════════


def _read(p: Path) -> Optional[str]:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
