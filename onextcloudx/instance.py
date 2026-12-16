from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .config_php_io import _OCC_MASK, occ_has_plain_secrets, parse_app_list, parse_config_php, parse_occ_config
from .context import Ctx
from .file_helpers import _read
from .knowledge_base import _SECRET_KEY_RE
from .php_parser import ParseError, PhpExpr
from .rule_catalogue import finding
from .secret_helpers import mask_tree, remember_secret

# ═══════════════════════════════════════════════════════════════
# INSTANCE MODEL
# ═══════════════════════════════════════════════════════════════


class Instance:
    """One Nextcloud / ownCloud deployment assembled from any combination of inputs."""

    def __init__(self, ctx: Ctx, install: Optional[Path] = None, config_files: Optional[List[Path]] = None,
                 occ_files: Optional[List[Path]] = None, app_files: Optional[List[Path]] = None,
                 display: str = "") -> None:
        self.ctx = ctx
        self.install = install
        self.config_files: List[Path] = list(config_files or [])
        self.occ_files: List[Path] = list(occ_files or [])
        self.app_files: List[Path] = list(app_files or [])
        self.display = display
        self.data: Dict[str, Any] = {}
        self.where: Dict[str, Tuple[str, int]] = {}
        self.occ_system: Dict[str, Any] = {}
        self.occ_apps: Dict[str, Dict[str, Any]] = {}
        self.apps_enabled: Dict[str, str] = {}
        self.apps_disabled: Dict[str, str] = {}
        self.have_occ = False
        self.have_apps = False
        self.read_errors: List[Tuple[str, str]] = []
        self.parse_errors: List[Tuple[str, str, int]] = []
        self.dynamic: List[Tuple[str, str, str, int]] = []
        self.suspicious: List[Tuple[str, str, int]] = []
        self.occ_secret_paths: List[Tuple[str, List[str]]] = []
        self.product = "nextcloud"

    # ------------------------------------------------------------------
    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def config_path(self) -> Optional[Path]:
        for p in self.config_files:
            if p.name == "config.php":
                return p
        return self.config_files[0] if self.config_files else None

    def load(self) -> "Instance":
        if self.install and not self.config_files:
            cdir = self.install / "config"
            if (cdir / "config.php").is_file():
                self.config_files.append(cdir / "config.php")
        if self.config_files:
            main = self.config_path()
            if main is not None and main.name == "config.php":
                extra = sorted(x for x in main.parent.glob("*.config.php") if x.is_file())
                for x in extra:
                    if x not in self.config_files:
                        self.config_files.append(x)
            if self.install is None and main is not None and main.parent.name == "config":
                cand = main.parent.parent
                if (cand / "index.php").exists() or (cand / "occ").exists() or (cand / "version.php").exists() \
                        or (cand / "status.php").exists():
                    self.install = cand
        ordered = sorted(self.config_files, key=lambda p: (p.name != "config.php", p.name))
        for p in ordered:
            d = self.disp(p)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_errors.append((d, str(e)))
                continue
            try:
                data, lines, dyn, sus = parse_config_php(text)
            except ParseError as e:
                self.parse_errors.append((d, e.msg, e.line))
                continue
            for k, v in data.items():
                self.data[k] = v
                self.where[k] = (d, lines.get(k, 0))
            for k, src, ln in dyn:
                self.dynamic.append((d, k, src, ln))
            for fn, ln in sus:
                self.suspicious.append((d, fn, ln))
        for p in self.occ_files:
            d = self.disp(p)
            try:
                system, apps = parse_occ_config(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as e:
                self.read_errors.append((d, "occ config export: " + str(e)))
                continue
            self.have_occ = True
            plain = occ_has_plain_secrets(system, apps)
            if plain:
                self.occ_secret_paths.append((d, plain))
            for k, v in system.items():
                if v == _OCC_MASK:
                    v = PhpExpr("masked-by-occ")
                self.occ_system[k] = v
                if k not in self.data:
                    self.data[k] = v
                    self.where[k] = (d, 0)
            for a, kv in apps.items():
                self.occ_apps.setdefault(a, {}).update(kv)
        for p in self.app_files:
            d = self.disp(p)
            try:
                en, dis = parse_app_list(p.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError) as e:
                self.read_errors.append((d, "occ app:list: " + str(e)))
                continue
            self.have_apps = True
            self.apps_enabled.update(en)
            self.apps_disabled.update(dis)
        if not self.have_apps and self.occ_apps:
            # derive enabled state from occ config (apps.<app>.enabled = yes|no)
            for a, kv in self.occ_apps.items():
                st = str(kv.get("enabled", "")).lower()
                if st in ("yes", "true", "1") or st.startswith("["):
                    self.apps_enabled[a] = str(kv.get("installed_version", ""))
                elif st in ("no", "false", "0"):
                    self.apps_disabled[a] = str(kv.get("installed_version", ""))
            self.have_apps = bool(self.apps_enabled)
        self._detect_product()
        for k, v in self.data.items():
            if _SECRET_KEY_RE.search(k):
                remember_secret(v)
        for key in ("redis", "objectstore", "dbdriveroptions", "log.condition", "mail_smtpstreamoptions"):
            mask_tree(self.data.get(key), key)
        for kv in self.occ_apps.values():
            mask_tree(kv)
        return self

    def _detect_product(self) -> None:
        if "marketplace.owncloud.com" in str(self.data.get("appstoreurl", "")):
            self.product = "owncloud"
        vp = self.install / "version.php" if self.install else None
        if vp is not None and vp.is_file():
            vt = _read(vp) or ""
            if "ownCloud" in vt and "Nextcloud" not in vt:
                self.product = "owncloud"
            m = re.search(r"\$OC_VersionString\s*=\s*'([^']+)'", vt)
            if m and not self.data.get("version"):
                self.data["version"] = m.group(1)
                self.where["version"] = (self.disp(vp), 0)

    # ------------------------------------------------------------------
    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def has(self, key: str) -> bool:
        return key in self.data

    def loc(self, key: str) -> Tuple[str, int]:
        if key in self.where:
            return self.where[key]
        cp = self.config_path()
        return (self.disp(cp) if cp else self.display, 0)

    def app(self, app: str, key: str, default: Any = None) -> Any:
        return self.occ_apps.get(app, {}).get(key, default)

    def app_on(self, app: str) -> Optional[bool]:
        if app in self.apps_enabled:
            return True
        if app in self.apps_disabled:
            return False
        return None if not self.have_apps else False

    def webroot(self) -> Optional[str]:
        """Server-namespace path of the installation directory."""
        if self.install is None:
            return None
        return self.disp(self.install)

    def F(self, rid: str, key: str = "", evidence: str = "", severity: Optional[str] = None,
          title: Optional[str] = None, file: str = "", line: int = 0) -> Dict[str, Any]:
        if key and not file:
            file, line = self.loc(key)
        return finding(rid, evidence=evidence, file=file or self.display, line=line, severity=severity, title=title)
