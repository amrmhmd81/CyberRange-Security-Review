# CyberRange — Security Review Agent (Completed Implementation)

## 1. Objective

The **CyberRange Security Review Agent** (`security_agent/`) is a read-only, PR-scoped security review assistant for the CyberRange Flask application. It runs automatically on GitHub Pull Requests (and locally via CLI) to help human reviewers identify, validate, correlate, and prioritize security issues without replacing human judgment.

> **Human-in-the-Loop Guarantee:** The agent is strictly advisory. It has read-only source permissions (`contents: read` in GitHub Actions) and **never modifies, commits, or merges source code**. Every finding carries an explicit `human_review_status` requiring a human reviewer to confirm, remediate, or record a scoped false positive.

---

## 2. Architecture & Workflow

```text
git diff --unified=0 base...head
        │
        ▼
[diff_parser.py]  ──► Exact changed files & added/modified line numbers
        │
        ▼
[scanners.py]     ──► Multi-scanner execution (PR-scoped only)
   ├── Bandit           (Python SAST — changed .py files/lines)
   ├── Semgrep          (Multi-language pattern rules — graceful fallback if unavailable)
   ├── pip-audit        (Dependency CVEs — runs only when requirements.txt changes)
   └── cyberrange-ast   (Domain-aware Flask/CyberRange AST + pattern rules)
        │
        ▼
[analyzer.py]     ──► Normalize -> Correlate (±3 lines) -> Context Validation
                      -> STRIDE Mapping -> Human-Approved FP Registry Check
        │
        ▼
[reporter.py]     ──► security_reports/security_review_report.md
                      security_reports/security_review_report.json
        │
        ▼
[.github/workflows/security-review.yml]
   ├── Uploads Markdown + JSON artifacts
   ├── Publishes report to GitHub Job Summary
   └── Posts/updates advisory PR comment for human reviewers
```

---

## 3. Requirement-by-Requirement Design

### 3.1 PR-Change Awareness (`security_agent/diff_parser.py`)
- Executes `git diff --unified=0 --no-color <base>...<head>` and parses unified diff hunk headers (`@@ -a,b +c,d @@`).
- Tracks only added or modified line numbers per non-deleted file.
- Every scanner filters its findings against the changed-line set (with ±1 line tolerance for multi-line statements), preventing legacy noise from unrelated code.

### 3.2 Multi-Scanner Integration & Graceful Failure Handling (`security_agent/scanners.py`)
| Scanner | Scope | Behavior When Unavailable / Failing |
|---|---|---|
| **Bandit** (`bandit==1.8.3`) | Changed `.py` files/lines | Marked `unavailable` or `error`; exact skipped files logged under `not_scanned`. |
| **Semgrep** (optional CLI) | Changed `.py`, `.html`, `.yml`, `.yaml` files | Marked `unavailable` if CLI is not installed; exact skipped files logged under `not_scanned` without crashing the pipeline. |
| **pip-audit** (`pip-audit==2.8.0`) | Triggered only when `requirements.txt` is modified | Marked `skipped` when `requirements.txt` is untouched; `unavailable`/`error` logged cleanly if missing or offline. |
| **cyberrange-ast** (built-in) | Changed application `.py` files/lines | Zero external binary dependencies; inspects Python AST and CyberRange-specific Flask anti-patterns (`execute()` string formatting, `|safe`, `users.role` mass assignment, unguarded `os.path.join` uploads, `SELECT * FROM challenges` in API routes, `debug=True`). |

### 3.3 Normalization & Multi-Scanner Correlation (`security_agent/models.py`, `security_agent/analyzer.py`)
- All scanners normalize outputs into a common `RawFinding` dataclass (`scanner`, `rule_id`, `title`, `file`, `line`, `end_line`, `severity`, `confidence`, `category`, `cwe`, `message`, `code_snippet`).
- Findings sharing the same `file` and `category` within **±3 lines** are merged into a single `ValidatedFinding` (`SR-001`, `SR-002`, ...).
- When two or more scanners corroborate the same issue, confidence is elevated to `HIGH` and all contributing scanners/rules are listed in `sources` and `rule_ids`.

### 3.4 Contextual Validation (Actionable vs. Likely False Positive)
- Inspects surrounding source lines (`±5` lines around the finding) to separate true risks from benign patterns:
  - **SQL Injection:** Checks whether parameterized `?` placeholders are used without string interpolation.
  - **Path Traversal:** Checks whether `secure_filename()` or `send_from_directory()` guards the local file operation (as demonstrated by `SR-001` in `security_reports/security_review_report.md`, which is automatically triaged as `Needs Human Triage (Likely FP)` rather than a blind Critical alert).
  - **Debug Mode:** Distinguishes hardcoded `debug=True` from environment-gated debug configuration (`os.environ.get(...)`).
  - **Test Files:** Identifies pytest `assert` statements and demo passwords in `tests/` as likely false positives.

### 3.5 Explainable STRIDE Mapping
Every finding is mapped to one or more **STRIDE** categories aligned with the CyberRange Threat Model (`docs/01_Threat_Modeling/01_Threat_Model_and_DFD.md`) trust boundaries (`TB1` Browser↔Flask, `TB2` Role/Tenant Authorization, `TB3` Flask↔SQLite/Filesystem):
- `sql_injection` → **Tampering / Information Disclosure** (crosses `TB3`)
- `xss_ssti` → **Elevation of Privilege / Tampering** (crosses `TB1`)
- `mass_assignment` → **Elevation of Privilege** (crosses `TB2`)
- `path_traversal` → **Information Disclosure / Tampering** (crosses `TB3`)
- `excessive_data_exposure` → **Information Disclosure** (crosses `TB2`)
- `debug_mode` → **Information Disclosure / Elevation of Privilege** (crosses `TB1`)
- `hardcoded_secret` → **Spoofing** (crosses `TB1`)
- `vulnerable_dependency` → **Elevation of Privilege / Denial of Service**
- `assert_used` → **Denial of Service / Tampering**

### 3.6 Human-Approved False-Positive Registry (`security_agent/false_positives.json`)
- False positives are stored in a version-controlled JSON registry requiring `status: "approved"`, `approved_by`, `approved_at`, `expires_at`, `scanner`, `rule_id`, `file_pattern` (glob-scoped), and `justification`.
- Matching entries are never deleted silently; they appear in Section 4 of the Markdown report and `suppressed_findings` in the JSON report for full auditability.
- Expired or unapproved entries are automatically ignored.

### 3.7 Report Contents (`security_reports/`)
Both `security_review_report.md` and `security_review_report.json` include all required fields for each finding:
- Finding ID and title (`SR-001`, ...)
- File and line number(s)
- Severity and confidence
- Security category, CWE, and STRIDE mapping with rationale
- Correlated scanners, evidence, contextual validation, and code snippet
- Potential impact
- Recommended remediation
- Human-review status (`Pending Human Review`, `Needs Human Triage (Likely FP)`, or `Suppressed (Human-Approved FP: ...)`)

---

## 4. Deliverables Checklist

- [x] Agent implementation under [`security_agent/`](security_agent/)
- [x] GitHub Actions workflow under [`.github/workflows/security-review.yml`](.github/workflows/security-review.yml)
- [x] Generated Markdown and JSON reports under [`security_reports/`](security_reports/)
- [x] Automated unit tests under [`tests/test_security_agent.py`](tests/test_security_agent.py)
- [x] Completed `AGENT_CHALLENGE.md`
- [x] Updated [`README.md`](README.md) with setup, execution, limitations, and reviewer workflow

---

## 5. Known Limitations

1. **Static & Local-Context Scope:** Contextual validation inspects a ±5 line window around each finding and does not perform full inter-procedural taint tracking across multiple modules.
2. **Optional Semgrep Binary:** Because Semgrep is heavy for lightweight CI runners, it is treated as an optional scanner; when absent, the agent explicitly reports which files were not scanned by Semgrep while still running Bandit, `pip-audit`, and `cyberrange-ast`.
3. **Business-Logic Flaws:** Complex multi-request logic bugs (e.g., race conditions, subtle authorization state machines) still require human code review and dedicated regression tests (`tests/test_security_regressions.py`).
