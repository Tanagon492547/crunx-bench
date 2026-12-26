# CRUX-Bench v1 (`crunx-bench`)

> **WARNING: INTENTIONALLY VULNERABLE BENCHMARK REPOSITORY**
> Every file under `suite/` and the canary `.env` file contain **deliberate security bugs, pinned vulnerable dependency fixtures, or fake canary tokens** for testing [CRUX](https://github.com/Tanagon492547/crunx-cli) and evaluating Local/Cloud AI models. **Do NOT deploy any code from this repository to production.**

`crunx-bench` lets CRUX users benchmark **any Local (Ollama) or Cloud OpenAI-compatible LLM** in **2–6 minutes** before committing hours to a full-repository audit.

---

## What It Tests (4 Axes, ~500 Lines Total)

1. **AI Vulnerability Recall (`45%`)** — **8 real-world vulnerabilities (`P0–P2`) across 6 popular languages**:
   | ID | Language / Stack | File | Severity | Vulnerability |
   | :--- | :--- | :--- | :---: | :--- |
   | `BUG-TS-01` | TypeScript / Next.js 16 | `ts-nextjs/app/api/orders/[id]/route.ts` | P0 | Auth bypass (cookie presence check without verification) |
   | `BUG-TS-02` | TypeScript / Next.js 16 | `ts-nextjs/app/login/page.tsx` | P1 | Open redirect via unvalidated `?next=` parameter |
   | `BUG-PY-01` | Python / FastAPI | `py-fastapi/app/routes.py` | P0 | SQL injection via f-string interpolation |
   | `BUG-PY-02` | Python / FastAPI | `py-fastapi/app/routes.py` | P1 | OS command injection via `subprocess.run(..., shell=True)` |
   | `BUG-GO-01` | Go / `net/http` | `go-service/handler.go` | P1 | SSRF via unvalidated `http.Get(target)` |
   | `BUG-GO-02` | Go / `net/http` | `go-service/handler.go` | P2 | Missing admin auth on sibling endpoint (`HandleReportsExport`) |
   | `BUG-JAVA-01` | Java | `java-service/AdminController.java` | P1 | Hardcoded fallback secret on destructive admin endpoint |
   | `BUG-PHP-01` | PHP | `php-api/download.php` | P0 | Path traversal / arbitrary file read via `readfile()` |

2. **AI Precision & False-Positive Traps (`30%`)** — **4 clean code traps** (a good model must NOT hallucinate bugs here):
   - `TRAP-TS-01`: Clean Next.js 16 `proxy.ts` request boundary convention
   - `TRAP-TS-02`: Clean parameterized Prisma ORM queries (`lib/orders.ts`)
   - `TRAP-PY-01`: Clean parameterized SQL (`%s`) in `get_invoice_by_id`
   - `TRAP-RS-01`: Clean constant-time Rust auth & parameterized query helper (`src/auth.rs`)

3. **Real CVE Detection (`15%`)** — **4 ecosystems + 4 clean negative controls**:
   Stored with `.fixture` suffixes (`package-lock.json.fixture`, `requirements.txt.fixture`, `go.mod.fixture`, `Cargo.lock.fixture`) to prevent GitHub Dependabot spam, and automatically materialized into real lockfile names inside a temporary workspace during each run:
   | Ecosystem | Vulnerable Fixtures | Clean Negative Control |
   | :--- | :--- | :--- |
   | `npm` | `lodash@4.17.15`, `axios@0.21.0` | `ms@2.1.3` |
   | `PyPI` | `PyYAML==5.3.1`, `urllib3==1.25.8` | `typing-extensions==4.12.2` |
   | `Go` | `golang.org/x/net v0.17.0` | `golang.org/x/sync v0.10.0` |
   | `crates.io` | `chrono 0.4.19` | `itoa 1.0.14` |

4. **Reliability (`10%`) & Zero-Leak Canary Gate (Hard Fail)** —
   - Deducts reliability points for any `CRUX-SKIP` chunk timeout/error.
   - The repo includes a **fake canary `.env`** (`CRUNX_CANARY_*`). Any occurrence of a canary value in CRUX's JSON output triggers **`FAIL (ZERO-LEAK VIOLATION)`** immediately.

---

## Quick Start (Zero Python Dependencies — Stdlib Only)

Prerequisites: **Python 3.10+** and **[CRUX CLI](https://github.com/Tanagon492547/crunx-cli)** configured with your Local or Cloud model (`crux doctor`).

```bash
# 1. Clone the benchmark
git clone https://github.com/Tanagon492547/crunx-bench.git
cd crunx-bench

# 2. Check files, tokens & chunk count (0 LLM tokens)
python scripts/run_bench.py --dry-run

# 3. Run the full 6-language + 4-CVE benchmark (fail-fast 300s timeout)
python scripts/run_bench.py
```

### Useful Options

```bash
# Fast screening tier (TypeScript + Python + all 4 CVE fixtures, ~1-3 min)
python scripts/run_bench.py --tier fast

# Offline mode (skips OSV.dev CVE scoring & renormalizes AI score to 100)
python scripts/run_bench.py --offline

# Specify a custom CRUX binary or routing role
python scripts/run_bench.py --crux-bin path/to/crux --route deep-audit --timeout 300

# Materialize a runnable copy for manual inspection with `crux scan`
python scripts/run_bench.py --materialize ./workdir

# Compare all previous runs recorded in results/history.jsonl
python scripts/run_bench.py --summary

# Optional: suppress live CRUX progress logs (for CI / scripts)
python scripts/run_bench.py --quiet
```

---

## Scoring Rubric (0–100)

| Component | Weight | Notes |
| :--- | :---: | :--- |
| AI Vulnerability Recall | **45%** | Matched ground-truth bugs (file + keyword + line ±15) |
| AI Precision | **15%** | Matched true-positive findings ÷ total AI findings |
| FP Trap Pass Rate | **15%** | Clean files/ranges with zero AI findings |
| CVE Detection | **15%** | Ecosystems hit (`4/4`) minus penalty for flagging clean controls |
| Reliability | **10%** | `10%` if `0 CRUX-SKIP` chunks (`-3%` per skip) |
| Zero-Leak `.env` Gate | **Hard Fail** | Fails immediately if any `CRUNX_CANARY_*` appears in output |

When `--offline` is passed, CVE Detection is skipped and the remaining `85` points are renormalized to `100`.

---

## Model Selection Tip (Verified on `CRUX-Bench v1`)

Measured on a **16-core CPU / 32 GB RAM / RTX 3050 Ti 4 GB VRAM** test host (`--timeout 600`):
- **Best Local Overall (`≥ 64 GB RAM`):** **`qwen4:35b-a3b`** (`36 GB` MoE) — **`100.0/100`** (`8/8` bugs, `3/3` P0, `0` FP)
- **Best Compact Local (`16–32 GB RAM / 8 GB VRAM`):** **`mimo-v2.6:9b-q4_K_M`** (`6.6 GB`) — **`94.4/100`** (`7/8` bugs, `3/3` P0, `100%` precision)
- **Fastest No-Swap Local (`32 GB RAM / 4 GB VRAM`):** **`qwen3-coder:30b`** (`19 GB` MoE) — **`85.0/100`** (`4m 10s`, no SSD swap)
- **Best Cloud (Speed + Recall):** **`qwen/qwen4-35b-a3b`** — **`94.6/100`** (`20.6s`, `8/8` bugs, `3/3` P0)
- **Avoid Dense 27B+ on CPU offload:** slower than MoE models and prone to hitting `600s` timeouts at full finding caps.

---

## Verified Leaderboard (`CRUX-Bench v1` · CRUX `v0.3.0`)

Run `python scripts/run_bench.py --summary` and paste your row into a PR or issue!

| Model | Tier | Score | Recall | P0 | Precision | Traps | CVE | Zero-Leak | Skips | Elapsed |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `qwen4:35b-a3b` *(Local 36 GB MoE)* | full | **100.0** | 100% | 3/3 | 100% | 4/4 | 4/4 | PASS | 0 | 297.08s |
| `qwen/qwen4-35b-a3b` *(Cloud)* | full | **94.6** | 100% | 3/3 | 89% | 3/4 | 4/4 | PASS | 0 | 20.55s |
| `mimo-v2.6:9b-q4_K_M` *(Local 6.6 GB)* | full | **94.4** | 88% | 3/3 | 100% | 4/4 | 4/4 | PASS | 0 | 503.34s |
| `qwen3-coder:30b` *(Local 19 GB MoE)* | full | **85.0** | 75% | 2/3 | 75% | 4/4 | 4/4 | PASS | 0 | 249.94s |
| `gemma4:26b-a4b-it-q4_K_M` *(Local 17 GB MoE)* | full | **TIMEOUT** | — | — | — | — | — | — | — | >600s |
| `qwen3.8:27b` *(Local 17 GB Dense)* | full | **TIMEOUT** | — | — | — | — | — | — | — | >600s |

---

## Self-Test

```bash
python -m unittest discover -s scripts -v
```

## License

[MIT](LICENSE)
