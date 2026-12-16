from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .audit_scoring import audit_targets, build_instance, filter_min, worst_severity
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .context import Ctx
from .demo_selftest import run_demo
from .discovery import discover
from .exports import EXPORTERS, _md_esc
from .hardened_templates import explain_rule, template_text
from .instance import Instance
from .rendering import render_result
from .rule_catalogue import RULES
from .severity import SEVERITIES, sev_at_least

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ONextcloudX --install /var/www/nextcloud                     audit webroot, config.php, data dir
  ONextcloudX --install /var/www/nextcloud --occ-config cfg.json --app-list apps.json
  ONextcloudX --config ./config.php                            audit one config.php (never executed)
  ONextcloudX --occ-config cfg.json                            audit an occ config:list export only
  ONextcloudX --root /mnt/image                                discover & audit an offline tree
  ONextcloudX --scan                                           discover installations on this host
  ONextcloudX --root /mnt/img --sarif -o onextcloudx.sarif --min-severity medium --fail-on high
  ONextcloudX --list-rules --format md
  ONextcloudX --explain ONX-070
  ONextcloudX --template config > config.hardened.php
  ONextcloudX --demo                                           self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(10) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ONextcloudX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ONextcloudX — offline, read-only Nextcloud / ownCloud configuration hardening auditor")
    parser.add_argument("-i", "--install", metavar="DIR", action="append",
                        help="installation directory (webroot containing config/config.php) (repeatable)")
    parser.add_argument("-c", "--config", metavar="FILE", action="append",
                        help="a config.php file (repeatable; *.config.php siblings are merged)")
    parser.add_argument("--occ-config", metavar="FILE", action="append",
                        help="occ config:list [--private] JSON export (attached to the first instance)")
    parser.add_argument("--app-list", metavar="FILE", action="append",
                        help="occ app:list export, JSON or text (attached to the first instance)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover installs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover installations on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / data-dir permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. ONX-070)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "config", "occ", "perms"],
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"ONextcloudX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)

    def resolve_all(vals: Optional[List[str]], want_dir: bool) -> Optional[List[Path]]:
        out: List[Path] = []
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None or (want_dir and not p.is_dir()) or (not want_dir and not p.is_file()):
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return None
            out.append(p)
        return out

    installs = resolve_all(args.install, True)
    configs = resolve_all(args.config, False)
    occs = resolve_all(args.occ_config, False)
    apps = resolve_all(args.app_list, False)
    if installs is None or configs is None or occs is None or apps is None:
        return 1
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        known = {str(p.resolve()) for p in installs}
        found = discover(base)
        for f in found:
            if str(f.resolve()) not in known:
                installs.append(f)
        if not found:
            print(f"[!] no Nextcloud / ownCloud installation discovered under {base}", file=sys.stderr)
    instances: List[Instance] = [build_instance(ctx, install=p) for p in installs]
    instances += [build_instance(ctx, config=p) for p in configs]
    if occs or apps:
        if instances:
            instances[0].occ_files.extend(occs)
            instances[0].app_files.extend(apps)
        else:
            instances.append(build_instance(ctx, occ=occs, apps=apps))
    if not instances:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(instances, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc

# ══ ENTRY POINT ═════════════════════════════════════════════════
