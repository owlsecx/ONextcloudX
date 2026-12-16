from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import time

from .identity_constants import __version__
from .checks import check_hygiene, instance_summary
from .colour_design_system import C
from .context import Ctx
from .discovery import _CHECKS
from .instance import Instance
from .rule_catalogue import finding
from .severity import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("ONX-198", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

def audit_instance(n: Instance) -> Dict[str, Any]:
    t0 = time.time()
    n.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in n.read_errors:
        ff.append(finding("ONX-199", file=disp, evidence=e))
    if not n.data and not n.have_apps and not n.install:
        ff.extend(check_hygiene(n))
        ff.append(finding("ONX-197", file=n.display, evidence="no parsable configuration — security checks skipped"))
        summary: Dict[str, Any] = {}
    else:
        for fn in _CHECKS:
            _safe_run(ff, lambda fn=fn: fn(n), n.display)
        summary = {}
        try:
            summary = instance_summary(n)
        except Exception as e:
            ff.append(finding("ONX-198", file=n.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("ONX-197", file=n.display, evidence=str(summary.get("role", n.product)) + ", " +
                          str(len(n.data)) + " system keys, " + str(sum(len(v) for v in n.occ_apps.values())) +
                          " app keys"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": n.display, "path": str(n.install or (n.config_path() or n.display)),
        "kind": n.product, "role": (summary or {}).get("role", PRODUCTS.get(n.product, n.product)),
        "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(instances: List[Instance], ctx: Ctx) -> Dict[str, Any]:
    reports = [audit_instance(n) for n in instances]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "ONextcloudX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def build_instance(ctx: Ctx, install: Optional[Path] = None, config: Optional[Path] = None,
                   occ: Optional[List[Path]] = None, apps: Optional[List[Path]] = None) -> Instance:
    if install is None and config is None:
        base = (occ or apps or [Path("occ")])[0]
        disp = ctx.display(base)
    else:
        disp = ctx.display(install if install is not None else config)  # type: ignore[arg-type]
    return Instance(ctx, install=install, config_files=[config] if config else None,
                    occ_files=occ or [], app_files=apps or [], display=disp)

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
