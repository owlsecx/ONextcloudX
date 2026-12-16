from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity_constants import __author__, __license__, __version__, __website__
from .audit_scoring import audit_targets, build_instance, filter_min
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .context import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .instance import Instance
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .severity import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False, optional: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        if not optional:
            err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(instances: List[Instance], ctx: Ctx, label: str = "") -> None:
    if not instances:
        warn("Nothing to audit.")
        return
    for i, n in enumerate(instances, 1):
        print(progress_bar(i, len(instances), label=n.display[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(instances, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_install() -> None:
    print_header("Audit a Nextcloud / ownCloud installation directory")
    hint("The webroot that contains config/config.php (e.g. /var/www/nextcloud). Optional occ exports enrich it.")
    p = _ask_path("Installation directory", must_dir=True)
    if not p:
        return
    if not (p / "config" / "config.php").is_file():
        warn("config/config.php not found below " + str(p) + " — webroot / data-dir checks only.")
    occ = _ask_path("occ config:list JSON export (optional, Enter to skip)", optional=True)
    apps = _ask_path("occ app:list export (optional, Enter to skip)", optional=True)
    ctx = Ctx(None)
    n = build_instance(ctx, install=p, occ=[occ] if occ else None, apps=[apps] if apps else None)
    _run_and_show([n], ctx, _safe_name(str(p)))

def module_audit_files() -> None:
    print_header("Audit individual files (config.php and/or occ exports)")
    hint("config.php is parsed with a safe PHP-literal tokenizer — never executed.")
    hint("occ config:list [--private] > config.json   ·   occ app:list --output=json > apps.json")
    cfg = _ask_path("config.php (Enter to skip)", optional=True)
    occ = _ask_path("occ config:list JSON (Enter to skip)", optional=True)
    apps = _ask_path("occ app:list export (Enter to skip)", optional=True)
    if not (cfg or occ or apps):
        err("Nothing to audit.")
        return
    ctx = Ctx(None)
    n = build_instance(ctx, config=cfg, occ=[occ] if occ else None, apps=[apps] if apps else None)
    _run_and_show([n], ctx, _safe_name(str(cfg or occ or apps)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Nextcloud / ownCloud installations under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    if not found:
        warn("No installation (config/config.php) found under " + str(base))
        return
    for f in found:
        ok("instance " + ctx.display(f))
    _run_and_show([build_instance(ctx, install=f) for f in found], ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /var/www, /srv, /opt, /usr/share/nginx ... Read-only, no network, nothing executed.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["category"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. ONX-010 or 10)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "config.php baseline", "2": "occ app-config script", "3": "ownership / permission script"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "config", "2": "occ", "3": "perms"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<22} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 0 <= nv <= 100000:
                        raise ValueError("value must be 0–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ONextcloudX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, never executed, no network connections.")
    hint("config.php is tokenised as a PHP array literal; code constructs are reported, not run.")
    hint("Scope: Nextcloud / ownCloud application config. Web server → OHttpdX, php.ini → OPhpIni.")
    hint("Secrets (secret, passwordsalt, dbpassword, SMTP / Redis / S3 keys) are masked unless show_secrets is on.")
    hint("Audit only systems you own or are authorised to assess.")

# ══ MENU ════════════════════════════════════════════════════════
