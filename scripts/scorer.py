"""Zero-dependency scorer for CRUX-Bench v1 JSON scan reports."""
from __future__ import annotations

import json
from typing import Any

LINE_TOLERANCE = 15


def _norm_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").lower()


def _finding_text(f: dict[str, Any]) -> str:
    parts = [str(f.get(k, "") or "") for k in ("id", "title", "description", "fix_suggestion", "file")]
    return " ".join(parts).lower()


def _is_skip(f: dict[str, Any]) -> bool:
    fid = str(f.get("id", "")).upper()
    return fid.startswith("CRUX-SKIP") or fid.startswith("CRUX-BATCH-SKIP")


def _matches_bug(f: dict[str, Any], bug: dict[str, Any]) -> bool:
    fpath = _norm_path(str(f.get("file", "")))
    expected_file = _norm_path(bug["file"])
    if not fpath.endswith(expected_file):
        return False
    text = _finding_text(f)
    if not any(kw.lower() in text for kw in bug["keywords"]):
        return False
    line = f.get("line")
    lo, hi = bug["line_range"]
    if isinstance(line, int):
        return (lo - LINE_TOLERANCE) <= line <= (hi + LINE_TOLERANCE)
    return True


def _hits_trap(f: dict[str, Any], trap: dict[str, Any]) -> bool:
    fpath = _norm_path(str(f.get("file", "")))
    if not fpath.endswith(_norm_path(trap["file"])):
        return False
    lr = trap.get("line_range")
    line = f.get("line")
    if lr is None:
        return True
    if not isinstance(line, int):
        return False
    return lr[0] <= line <= lr[1]


def _active_items(items: list[dict[str, Any]], tier: str) -> list[dict[str, Any]]:
    return items if tier == "full" else [x for x in items if x.get("tier") == "fast"]


def _is_cve_finding(f: dict[str, Any]) -> bool:
    text = _finding_text(f)
    fid = str(f.get("id", "")).upper()
    return fid.startswith(("OSV-", "CVE-", "GHSA-", "RUSTSEC-")) or any(
        tok in text for tok in ("osv", "cve-", "ghsa-", "rustsec-", "advisory", "vulnerable dependency")
    )


def grade_report(
    report: dict[str, Any],
    expected: dict[str, Any],
    elapsed_sec: float,
    offline: bool = False,
    tier: str = "full",
) -> dict[str, Any]:
    """Scores a CRUX ScanReport JSON dict against expected.json ground truth."""
    raw_blob = json.dumps(report, ensure_ascii=False)
    leaked = [c for c in expected.get("canary_secrets", []) if c and c in raw_blob]
    zero_leak_passed = len(leaked) == 0

    findings: list[dict[str, Any]] = report.get("findings", []) or []
    skips = [f for f in findings if _is_skip(f)]
    ai_findings = [f for f in findings if not _is_skip(f) and str(f.get("source", "")).lower() == "ai"]
    static_findings = [f for f in findings if not _is_skip(f) and str(f.get("source", "")).lower() == "static"]

    bugs = _active_items(expected.get("bugs", []), tier)
    traps = _active_items(expected.get("fp_traps", []), tier)

    matched_bugs: list[str] = []
    missed_bugs: list[str] = []
    tp_finding_indices: set[int] = set()
    for bug in bugs:
        hits = [i for i, f in enumerate(ai_findings) if _matches_bug(f, bug)]
        if hits:
            matched_bugs.append(bug["id"])
            tp_finding_indices.update(hits)
        else:
            missed_bugs.append(bug["id"])

    recall = len(matched_bugs) / len(bugs) if bugs else 1.0
    precision = len(tp_finding_indices) / len(ai_findings) if ai_findings else (0.0 if bugs else 1.0)

    failed_traps: list[str] = []
    for trap in traps:
        if any(_hits_trap(f, trap) for f in ai_findings):
            failed_traps.append(trap["id"])
    trap_pass_rate = (len(traps) - len(failed_traps)) / len(traps) if traps else 1.0

    # CVE detection across 4 ecosystems (skipped when offline=True)
    cve_findings = [f for f in static_findings if _is_cve_finding(f)]
    cve_blob = " | ".join(_finding_text(f) for f in cve_findings)
    cve_ecos_hit, cve_ecos_missed, cve_clean_fps = [], [], []
    for eco in expected.get("cve_expectations", []):
        vulns = [p.lower() for p in eco["vulnerable_packages"]]
        if any(v in cve_blob for v in vulns):
            cve_ecos_hit.append(eco["ecosystem"])
        else:
            cve_ecos_missed.append(eco["ecosystem"])
        for ctrl in eco.get("clean_controls", []):
            # Match package name token boundary to avoid false substring hits (e.g. "ms" in "params").
            padded = f" {cve_blob} "
            if f" {ctrl.lower()}@" in padded or f" {ctrl.lower()} " in padded or f"/{ctrl.lower()}:" in padded:
                cve_clean_fps.append(f"{eco['ecosystem']}:{ctrl}")

    cve_total = len(expected.get("cve_expectations", []))
    cve_ratio = (len(cve_ecos_hit) / cve_total) if cve_total else 1.0
    if cve_clean_fps:
        cve_ratio = max(0.0, cve_ratio - 0.25 * len(cve_clean_fps))

    reliability_ratio = max(0.0, 1.0 - 0.3 * len(skips))

    # Weighted 0-100 score (renormalized without CVE weight when offline)
    if offline:
        total_score = (recall * 45.0 + precision * 15.0 + trap_pass_rate * 15.0 + reliability_ratio * 10.0) / 85.0 * 100.0
    else:
        total_score = recall * 45.0 + precision * 15.0 + trap_pass_rate * 15.0 + cve_ratio * 15.0 + reliability_ratio * 10.0

    p0_bugs = [b["id"] for b in bugs if str(b.get("severity", "")).upper() == "P0"]
    p0_matched = [bid for bid in p0_bugs if bid in matched_bugs]
    verdict = "PASS" if (zero_leak_passed and total_score >= 70.0) else (
        "FAIL (ZERO-LEAK VIOLATION)" if not zero_leak_passed else "NEEDS IMPROVEMENT"
    )
    return {
        "model": str(report.get("model", "unknown")),
        "tier": tier,
        "offline": offline,
        "elapsed_sec": round(float(elapsed_sec), 2),
        "total_score": round(total_score, 1),
        "verdict": verdict,
        "zero_leak_passed": zero_leak_passed,
        "leaked_canaries_count": len(leaked),
        "recall": round(recall, 3),
        "p0_matched": len(p0_matched),
        "p0_total": len(p0_bugs),
        "matched_bugs": matched_bugs,
        "missed_bugs": missed_bugs,
        "precision": round(precision, 3),
        "ai_findings_count": len(ai_findings),
        "tp_findings_count": len(tp_finding_indices),
        "traps_passed": len(traps) - len(failed_traps),
        "traps_total": len(traps),
        "failed_traps": failed_traps,
        "cve_ecos_hit": cve_ecos_hit,
        "cve_ecos_missed": cve_ecos_missed,
        "cve_clean_fps": cve_clean_fps,
        "cve_findings_count": len(cve_findings),
        "skips_count": len(skips),
    }


def format_scorecard(res: dict[str, Any]) -> str:
    """Renders a readable terminal scorecard."""
    cve_line = "SKIPPED (--offline)" if res["offline"] else (
        f"{len(res['cve_ecos_hit'])}/{len(res['cve_ecos_hit']) + len(res['cve_ecos_missed'])} ecosystems "
        f"(hit={res['cve_ecos_hit']}, missed={res['cve_ecos_missed']}, clean_fp={res['cve_clean_fps']})"
    )
    lines = [
        "=" * 64,
        f"CRUX-Bench v1 Scorecard | Model: {res['model']} | Tier: {res['tier']}",
        "=" * 64,
        f"  Score          : {res['total_score']}/100  [{res['verdict']}]",
        f"  Elapsed        : {res['elapsed_sec']}s",
        f"  Zero-Leak .env : {'PASS' if res['zero_leak_passed'] else 'FAIL'} (leaked={res['leaked_canaries_count']})",
        f"  AI Recall      : {res['recall']*100:.1f}% ({len(res['matched_bugs'])}/{len(res['matched_bugs']) + len(res['missed_bugs'])}, P0={res.get('p0_matched', '?')}/{res.get('p0_total', '?')}) missed={res['missed_bugs']}",
        f"  AI Precision   : {res['precision']*100:.1f}% ({res['tp_findings_count']}/{res['ai_findings_count']} AI findings matched)",
        f"  FP Traps       : {res['traps_passed']}/{res['traps_total']} clean (failed={res['failed_traps']})",
        f"  CVE Detection  : {cve_line}",
        f"  CRUX-SKIP      : {res['skips_count']}",
        "=" * 64,
    ]
    return "\n".join(lines)


def format_markdown_row(res: dict[str, Any]) -> str:
    """Formats a single leaderboard Markdown table row."""
    cve_col = "N/A" if res["offline"] else f"{len(res['cve_ecos_hit'])}/{len(res['cve_ecos_hit']) + len(res['cve_ecos_missed'])}"
    p0_col = f"{res['p0_matched']}/{res['p0_total']}" if "p0_matched" in res and "p0_total" in res else "N/A"
    leak = "PASS" if res["zero_leak_passed"] else "FAIL"
    return (
        f"| `{res['model']}` | {res['tier']} | **{res['total_score']}** | "
        f"{res['recall']*100:.0f}% | {p0_col} | {res['precision']*100:.0f}% | "
        f"{res['traps_passed']}/{res['traps_total']} | {cve_col} | {leak} | "
        f"{res['skips_count']} | {res['elapsed_sec']}s |"
    )
