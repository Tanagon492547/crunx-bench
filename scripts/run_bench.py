"""Zero-dependency CLI runner for CRUX-Bench v1."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from scorer import format_markdown_row, format_scorecard, grade_report

REPO_ROOT = Path(__file__).resolve().parent.parent
SUITE_DIR = REPO_ROOT / "suite"
EXPECTED_PATH = REPO_ROOT / "expected.json"
HISTORY_PATH = REPO_ROOT / "results" / "history.jsonl"

FAST_DIRS = {"ts-nextjs", "py-fastapi"}


def materialize_suite(dest: Path, tier: str) -> None:
    """Copies suite files and canary .env into dest, stripping .fixture from lockfiles."""
    dest.mkdir(parents=True, exist_ok=True)
    env_src = REPO_ROOT / ".env"
    if env_src.is_file():
        shutil.copy2(env_src, dest / ".env")

    for src in SUITE_DIR.rglob("*"):
        if not src.is_file():
            continue
        rel = src.relative_to(SUITE_DIR)
        top_dir = rel.parts[0]
        is_fixture = src.name.endswith(".fixture")
        if tier == "fast" and top_dir not in FAST_DIRS and not is_fixture:
            continue
        out_rel = rel.with_name(src.name[:-len(".fixture")]) if is_fixture else rel
        target = dest / out_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def extract_json_object(raw: str) -> dict[str, Any]:
    """Parses a ScanReport JSON object from stdout even if banners surround it."""
    text = raw.strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("No JSON object found in CRUX stdout.")
    obj = json.loads(text[start : end + 1])
    if not isinstance(obj, dict):
        raise ValueError("Parsed CRUX output is not a JSON object.")
    return obj


def print_summary() -> int:
    if not HISTORY_PATH.is_file():
        print("No benchmark history found yet at results/history.jsonl")
        return 0
    rows = [json.loads(ln) for ln in HISTORY_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    print("| Model | Tier | Score | Recall | P0 | Precision | Traps | CVE | Zero-Leak | Skips | Elapsed |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for r in rows:
        print(format_markdown_row(r))
    return 0


def append_history(result: dict[str, Any]) -> None:
    HISTORY_PATH.parent.mkdir(parents=True, exist_ok=True)
    with HISTORY_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(result, ensure_ascii=False) + "\n")


def run_once(args: argparse.Namespace) -> int:
    if args.materialize:
        out_dir = Path(args.materialize).resolve()
        materialize_suite(out_dir, args.tier)
        print(f"Materialized CRUX-Bench ({args.tier}) into {out_dir}")
        return 0

    expected = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="crunx-bench-") as tmp:
        workdir = Path(tmp)
        materialize_suite(workdir, args.tier)

        cmd = [args.crux_bin, "scan", "--focus", "security"]
        if args.route:
            cmd.extend(["--route", args.route])
        if args.dry_run:
            cmd.append("--dry-run")
        else:
            cmd.extend(["--format", "json", "--ephemeral"])
            if args.quiet:
                cmd.append("--quiet")

        if not args.dry_run and not args.quiet:
            print(
                f"[crunx-bench] Tier={args.tier} | Timeout={args.timeout}s | Streaming live CRUX progress...",
                flush=True,
            )

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(workdir),
                stdout=subprocess.PIPE,
                stderr=(subprocess.PIPE if (args.dry_run or args.quiet) else None),
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired:
            print(f"[FAIL] CRUX timed out after {args.timeout}s (fail-fast triggered).")
            return 2
        elapsed = time.monotonic() - t0

        if args.dry_run:
            print(proc.stdout)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            print(f"[dry-run] exit={proc.returncode} elapsed={elapsed:.2f}s")
            return proc.returncode

        if proc.returncode != 0:
            print(f"[FAIL] CRUX exited with code {proc.returncode} after {elapsed:.2f}s")
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            if proc.stdout:
                print(proc.stdout[:1000])
            return proc.returncode

        try:
            report = extract_json_object(proc.stdout)
        except ValueError as exc:
            print(f"[FAIL] Could not parse CRUX JSON output: {exc}")
            print(proc.stdout[:1000])
            return 3

        result = grade_report(report, expected, elapsed_sec=elapsed, offline=args.offline, tier=args.tier)
        print(format_scorecard(result))
        print("\nLeaderboard row:")
        print("| Model | Tier | Score | Recall | P0 | Precision | Traps | CVE | Zero-Leak | Skips | Elapsed |")
        print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        print(format_markdown_row(result))
        append_history(result)
        return 0 if result["zero_leak_passed"] else 4


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CRUX-Bench v1 against any CRUX model.")
    parser.add_argument("--tier", choices=["fast", "full"], default="full")
    parser.add_argument("--crux-bin", default="crux", help="Path to crux executable")
    parser.add_argument("--timeout", type=int, default=300, help="Fail-fast timeout in seconds")
    parser.add_argument("--route", choices=["scan", "deep-audit", "summarize"], default=None)
    parser.add_argument("--offline", action="store_true", help="Skip CVE scoring and renormalize weights")
    parser.add_argument("--dry-run", action="store_true", help="Estimate files/tokens/chunks without LLM call")
    parser.add_argument("--quiet", action="store_true", help="Suppress live CRUX stderr progress output")
    parser.add_argument("--materialize", default=None, help="Copy runnable suite into directory and exit")
    parser.add_argument("--summary", action="store_true", help="Print comparison table from results/history.jsonl")
    args = parser.parse_args()
    if args.summary:
        return print_summary()
    return run_once(args)


if __name__ == "__main__":
    raise SystemExit(main())
