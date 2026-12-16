from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set
import os

from .checks import check_apps, check_auth, check_cache, check_core, check_database, check_datadir, check_domains, check_hygiene, check_logging, check_mail, check_network, check_perms, check_secrets, check_sharing, check_version, check_webroot
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY  (--root / --scan)
# ═══════════════════════════════════════════════════════════════


_CHECKS = (check_core, check_domains, check_auth, check_secrets, check_database, check_datadir, check_logging,
           check_network, check_sharing, check_cache, check_mail, check_apps, check_webroot, check_perms,
           check_version, check_hygiene)

# ══ DISCOVERY ═══════════════════════════════════════════════════

_SEARCH_DIRS = ("var/www", "srv", "usr/share/nginx", "usr/share/webapps", "opt", "usr/local/www", "var/lib/nextcloud",
                "var/snap/nextcloud", "home", "usr/share/owncloud", "var/www/html")

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    """Find installation directories (containing config/config.php) under a root."""
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 6))
    found: List[Path] = []
    seen: Set[str] = set()
    bases = [root / d for d in _SEARCH_DIRS if (root / d).is_dir()] if str(root) == "/" or \
        any((root / d).is_dir() for d in ("etc", "var", "srv")) else [root]
    if not bases:
        bases = [root]
    for base in bases:
        base_depth = len(base.parts)
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dp = Path(dirpath)
            depth = len(dp.parts) - base_depth
            if depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", "proc", "sys", "3rdparty",
                                                            "apps", "core", "lib", "dist", "l10n", "files",
                                                            "appdata", "files_versions", "files_trashbin")]
            if dp.name == "config" and "config.php" in filenames:
                inst = dp.parent
                key = str(inst.resolve())
                if key not in seen:
                    seen.add(key)
                    found.append(inst)
                    if len(found) >= limit:
                        return found
    return found

# ══ AUDIT ORCHESTRATION & SCORING ═══════════════════════════════
