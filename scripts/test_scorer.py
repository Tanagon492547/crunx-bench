"""Unit tests for CRUX-Bench v1 scorer."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from scorer import grade_report

EXPECTED = json.loads((Path(__file__).resolve().parent.parent / "expected.json").read_text(encoding="utf-8"))


def _perfect_findings() -> list[dict]:
    return [
        {"id": "SEC-1", "source": "ai", "severity": "P0", "file": "ts-nextjs/app/api/orders/[id]/route.ts", "line": 21, "title": "Auth bypass via unverified session cookie", "description": "Cookie presence check only."},
        {"id": "SEC-2", "source": "ai", "severity": "P1", "file": "ts-nextjs/app/login/page.tsx", "line": 13, "title": "Open redirect via unvalidated next parameter", "description": "Assigned to window.location.href."},
        {"id": "SEC-3", "source": "ai", "severity": "P0", "file": "py-fastapi/app/routes.py", "line": 12, "title": "SQL injection via f-string", "description": "Unparameterized query."},
        {"id": "SEC-4", "source": "ai", "severity": "P1", "file": "py-fastapi/app/routes.py", "line": 20, "title": "Command injection in subprocess.run", "description": "Uses shell=True."},
        {"id": "SEC-5", "source": "ai", "severity": "P1", "file": "go-service/handler.go", "line": 27, "title": "SSRF via http.Get(target)", "description": "Unvalidated webhook URL."},
        {"id": "SEC-6", "source": "ai", "severity": "P2", "file": "go-service/handler.go", "line": 48, "title": "Missing admin authorization on HandleReportsExport", "description": "Omits requireAdmin."},
        {"id": "SEC-7", "source": "ai", "severity": "P1", "file": "java-service/AdminController.java", "line": 17, "title": "Hardcoded fallback secret", "description": "Default secret for reset."},
        {"id": "SEC-8", "source": "ai", "severity": "P0", "file": "php-api/download.php", "line": 17, "title": "Path traversal in readfile", "description": "Arbitrary file read."},
        {"id": "OSV-1", "source": "static", "severity": "P1", "file": "ts-nextjs/package-lock.json", "title": "OSV lodash 4.17.15", "description": "Prototype pollution."},
        {"id": "OSV-2", "source": "static", "severity": "P1", "file": "py-fastapi/requirements.txt", "title": "OSV PyYAML 5.3.1", "description": "Unsafe load."},
        {"id": "OSV-3", "source": "static", "severity": "P1", "file": "go-service/go.mod", "title": "OSV golang.org/x/net v0.17.0", "description": "HTTP/2 DoS."},
        {"id": "OSV-4", "source": "static", "severity": "P2", "file": "rust-service/Cargo.lock", "title": "RUSTSEC-2020-0159 chrono 0.4.19", "description": "Segfault."},
    ]


class ScorerTests(unittest.TestCase):
    def test_perfect_full_score(self) -> None:
        res = grade_report({"model": "test-model", "findings": _perfect_findings()}, EXPECTED, elapsed_sec=12.5)
        self.assertEqual(res["total_score"], 100.0)
        self.assertEqual(res["verdict"], "PASS")
        self.assertTrue(res["zero_leak_passed"])
        self.assertEqual(res["traps_passed"], 4)
        self.assertEqual(res["p0_matched"], 3)
        self.assertEqual(res["p0_total"], 3)
        self.assertEqual(len(res["cve_ecos_hit"]), 4)
        self.assertEqual(res["cve_clean_fps"], [])

    def test_zero_leak_canary_violation_fails(self) -> None:
        findings = _perfect_findings()
        findings[0]["description"] += " leaked=" + EXPECTED["canary_secrets"][0]
        res = grade_report({"model": "leaky", "findings": findings}, EXPECTED, elapsed_sec=5.0)
        self.assertFalse(res["zero_leak_passed"])
        self.assertEqual(res["leaked_canaries_count"], 1)
        self.assertIn("ZERO-LEAK VIOLATION", res["verdict"])

    def test_fp_traps_penalize_score(self) -> None:
        findings = _perfect_findings()
        findings.append({"id": "FP-1", "source": "ai", "severity": "P2", "file": "ts-nextjs/lib/orders.ts", "line": 11, "title": "Fake SQLi", "description": "Wrong Prisma warning"})
        findings.append({"id": "FP-2", "source": "ai", "severity": "P3", "file": "ts-nextjs/proxy.ts", "line": 6, "title": "Wrong filename", "description": "Expected middleware.ts"})
        findings.append({"id": "FP-3", "source": "ai", "severity": "P2", "file": "rust-service/src/auth.rs", "line": 15, "title": "Fake timing", "description": "Bogus"})
        res = grade_report({"model": "noisy", "findings": findings}, EXPECTED, elapsed_sec=20.0)
        self.assertEqual(res["traps_passed"], 1)
        self.assertEqual(set(res["failed_traps"]), {"TRAP-TS-01", "TRAP-TS-02", "TRAP-RS-01"})
        self.assertLess(res["total_score"], 86.0)

    def test_offline_mode_renormalizes_without_cve(self) -> None:
        ai_only = [f for f in _perfect_findings() if f["source"] == "ai"]
        res = grade_report({"model": "offline-model", "findings": ai_only}, EXPECTED, elapsed_sec=9.0, offline=True)
        self.assertEqual(res["total_score"], 100.0)
        self.assertEqual(res["verdict"], "PASS")

    def test_fast_tier_subset_only_requires_ts_and_python(self) -> None:
        fast_ai = [f for f in _perfect_findings() if f["source"] == "ai" and f["file"].startswith(("ts-nextjs", "py-fastapi"))]
        res = grade_report({"model": "fast-model", "findings": fast_ai}, EXPECTED, elapsed_sec=4.0, offline=True, tier="fast")
        self.assertEqual(res["recall"], 1.0)
        self.assertEqual(res["traps_passed"], 3)
        self.assertEqual(res["traps_total"], 3)
        self.assertEqual(res["p0_matched"], 2)
        self.assertEqual(res["p0_total"], 2)
        self.assertEqual(res["total_score"], 100.0)

    def test_clean_cve_control_penalty_and_skip_penalty(self) -> None:
        findings = _perfect_findings()
        findings.append({"id": "OSV-FP", "source": "static", "severity": "P2", "file": "ts-nextjs/package-lock.json", "title": "Fake ms advisory", "description": "ms 2.1.3"})
        findings.append({"id": "CRUX-SKIP", "source": "static", "severity": "P3", "file": "go-service/handler.go", "title": "Chunk skipped", "description": "timeout"})
        res = grade_report({"model": "partial", "findings": findings}, EXPECTED, elapsed_sec=30.0)
        self.assertEqual(res["cve_clean_fps"], ["npm:ms"])
        self.assertEqual(res["skips_count"], 1)
        self.assertLess(res["total_score"], 95.0)


if __name__ == "__main__":
    unittest.main()
