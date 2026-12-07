# CyberRange — Product Security Review & Hardened Platform

A Flask-based CTF Competition Platform reviewed, threat-modeled, remediated, tested, and protected with a PR-scoped Security Review Agent as part of the **Secure Software Development** final project.

> **Safety Notice:** Run locally or in an isolated teaching environment only. Never commit real production credentials, tokens, or personal data.

---

## Repository Structure

```text
.
├── app.py                                  # Remediated CyberRange Flask application
├── requirements.txt                        # Application runtime dependencies
├── requirements-agent.txt                  # Security Review Agent scanner dependencies
├── pytest.ini                              # Pytest configuration
├── AGENT_CHALLENGE.md                      # Completed Security Review Agent design & deliverables doc
├── docs/
│   ├── 01_Threat_Modeling/                 # Threat Model, Level 1 DFD, Microsoft TMT analysis (.tm7, .htm, .png)
│   └── 02_Code_Review/                     # Manual Code Review Report (F-01..F-10) & Local Validation Evidence
├── security_agent/                         # PR-scoped Security Review Agent package
│   ├── cli.py                              # CLI entrypoint (`python -m security_agent.cli`)
│   ├── diff_parser.py                      # Unified git diff parser (changed files & lines)
│   ├── scanners.py                         # Bandit, Semgrep, pip-audit, and CyberRange AST scanners
│   ├── analyzer.py                         # Correlation, contextual validation, STRIDE mapping, FP matching
│   ├── reporter.py                         # Markdown and JSON report generator
│   └── false_positives.json                # Human-approved, scoped false-positive registry
├── security_reports/                       # Generated Markdown and JSON security review reports
├── tests/
│   ├── test_smoke.py                       # Basic availability smoke test
│   ├── test_security_regressions.py        # 10 regression tests covering F-01 through F-10
│   └── test_security_agent.py              # 7 unit tests for the Security Review Agent
└── .github/workflows/
    ├── tests.yml                           # Automated pytest CI workflow
    └── security-review.yml                 # PR-scoped Security Review Agent workflow
```

---

## Security Remediations Completed (Issues #1–#4, PRs #5–#8)

| ID | Vulnerability | CWE | Fix PR |
|---|---|---|---|
| **F-01** | SQL Injection in `/login` and `/search` | CWE-89 | PR #5 |
| **F-02** | Reflected XSS & Jinja2 SSTI in `page()` / `/search` / challenge rendering | CWE-79 / CWE-1336 | PR #5 |
| **F-03** | Privilege Escalation via Role Mass Assignment in `/profile` | CWE-915 | PR #6 |
| **F-04** | Path Traversal / Arbitrary File Read in `/challenges/<id>/file` | CWE-22 | PR #7 |
| **F-05** | Broken Access Control / IDOR in `/api/teams/<id>/submissions` | CWE-639 | PR #6 |
| **F-06** | Duplicate Flag Submission & Scoring Race Condition | CWE-362 / CWE-840 | PR #8 |
| **F-07** | Unpublished Challenge Access & Unscoped Leaderboard | CWE-840 | PR #6 |
| **F-08** | Hardcoded Secret Key, Weak Session Cookie Flags, Broken Logout & `debug=True` | CWE-798 / CWE-613 | PR #8 |
| **F-09** | Missing CSRF Protection on State-Changing `POST` Routes | CWE-352 | PR #8 |
| **F-10** | Excessive API Data Exposure (`flag_hash`, `submitted_flag`) & Unrestricted File Upload | CWE-200 / CWE-434 | PR #7 |

---

## Setup & Running Locally

Requires **Python 3.10+**.

```bash
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The SQLite database (`instance/cyberrange.sqlite`) is initialized automatically on first launch.

### Demo Accounts
| Username | Password | Role |
|---|---|---|
| `admin` | `AdminPass!2026` | `admin` |
| `maya` | `MayaPass!2026` | `player` |
| `omar` | `OmarPass!2026` | `player` |
| `sara` | `SaraPass!2026` | `author` |

### Running Tests
```bash
pytest -v
```
Runs all 18 tests across `test_smoke.py`, `test_security_regressions.py`, and `test_security_agent.py`.

---

## Security Review Agent (`security_agent/`)

### 1. Local Setup & Execution
Install the agent's scanner dependencies (kept separate from application runtime packages):

```bash
pip install -r requirements-agent.txt
```

Run a PR-scoped review comparing any base ref against `HEAD`:

```bash
python -m security_agent.cli --base origin/main --head HEAD --out-dir security_reports
```

Outputs:
- `security_reports/security_review_report.md` — Human-readable Markdown report
- `security_reports/security_review_report.json` — Machine-readable JSON report

### 2. GitHub Actions Integration
[`.github/workflows/security-review.yml`](.github/workflows/security-review.yml) runs automatically on every `pull_request` (`opened`, `synchronize`, `reopened`) and via manual `workflow_dispatch`:
- Uses least-privilege permissions (`contents: read`, `pull-requests: write`).
- Scans only the files and lines modified in the PR diff.
- Uploads `security_reports/` as a downloadable workflow artifact (`cyberrange-security-review-reports`).
- Publishes the Markdown summary to the GitHub Actions Job Summary and posts/updates an advisory comment on the PR.
- **Never modifies, commits, or merges code.**

### 3. How Human Reviewers Use the Results
1. **Check Section 1 (Scanner Coverage):** Verify which scanners ran (`OK`), which were `SKIPPED`, and whether any tool was `UNAVAILABLE` (and therefore what was not scanned).
2. **Triage Section 3 (Findings Requiring Human Review):**
   - `Pending Human Review`: Confirm exploitability in context, request fixes from the PR author, and require a regression test before approving the PR.
   - `Needs Human Triage (Likely FP)`: Verify the local guard cited in **Contextual Validation** (for example, `secure_filename()` or parameterized `?` SQL).
3. **Record Approved False Positives (Optional):** If a finding is verified as benign and recurring, add a narrowly scoped entry to [`security_agent/false_positives.json`](security_agent/false_positives.json) with `status: "approved"`, `file_pattern`, `rule_id`, `approved_by`, `approved_at`, `expires_at`, and `justification`. Review the JSON change via normal PR approval.

### 4. Limitations
- **Local-Window Context Validation:** Contextual checks inspect ±5 lines around each finding rather than performing full inter-procedural dataflow analysis.
- **Optional Semgrep:** If `semgrep` is not installed in the runner environment, the agent degrades gracefully and explicitly lists the unscanned files in the report.
- **Advisory Only:** Automated scanners cannot reliably detect complex business-logic or race-condition vulnerabilities on their own; human security review and regression testing remain mandatory.
