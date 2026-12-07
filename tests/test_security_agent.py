import json
import os
from unittest import mock

from security_agent.analyzer import correlate_and_validate
from security_agent.diff_parser import parse_unified_diff
from security_agent.models import RawFinding, ReviewReport, ScannerStatus
from security_agent.reporter import write_reports
from security_agent.scanners import run_bandit, run_cyberrange_ast_scanner, run_semgrep


def test_parse_unified_diff_extracts_only_changed_lines():
    sample_diff = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -10,0 +11,3 @@
+line_11 = 1
+line_12 = 2
+line_13 = 3
@@ -40,2 +43 @@
+line_43 = 4
diff --git a/deleted.py b/deleted.py
deleted file mode 100644
--- a/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-old
"""
    changed = parse_unified_diff(sample_diff)
    assert "app.py" in changed
    assert changed["app.py"] == {11, 12, 13, 43}
    assert "deleted.py" not in changed


def test_multi_scanner_correlation_merges_and_boosts_confidence(tmp_path):
    target_file = tmp_path / "sample_app.py"
    target_file.write_text(
        "def search(db, q):\n"
        "    return db.execute(f'SELECT * FROM challenges WHERE title = {q}')\n",
        encoding="utf-8",
    )

    f1 = RawFinding(
        scanner="bandit",
        rule_id="B608",
        title="Hardcoded Sql Expressions",
        file="sample_app.py",
        line=2,
        end_line=2,
        severity="MEDIUM",
        confidence="MEDIUM",
        category="sql_injection",
        cwe="CWE-89",
        message="Possible SQL injection vector through string-based query construction.",
        code_snippet="2:     return db.execute(f'SELECT * FROM challenges WHERE title = {q}')",
    )
    f2 = RawFinding(
        scanner="cyberrange-ast",
        rule_id="CR-SQLI-01",
        title="Dynamic SQL Query Construction in execute()",
        file="sample_app.py",
        line=2,
        end_line=2,
        severity="CRITICAL",
        confidence="HIGH",
        category="sql_injection",
        cwe="CWE-89",
        message="SQL query passed to execute() is built with f-string.",
        code_snippet="2:     return db.execute(f'SELECT * FROM challenges WHERE title = {q}')",
    )

    active, suppressed = correlate_and_validate(str(tmp_path), [f1, f2], fp_path=None)
    assert len(suppressed) == 0
    assert len(active) == 1

    merged = active[0]
    assert merged.severity == "CRITICAL"
    assert merged.confidence == "HIGH"
    assert merged.sources == ["bandit", "cyberrange-ast"]
    assert "Tampering" in merged.stride
    assert merged.stride_rationale
    assert merged.human_review_status == "Pending Human Review"


def test_contextual_validation_flags_parameterized_sql_as_likely_fp(tmp_path):
    target_file = tmp_path / "safe_query.py"
    target_file.write_text(
        "def find_user(db, name):\n"
        "    return db.execute('SELECT id FROM users WHERE username = ?', (name,))\n",
        encoding="utf-8",
    )

    rf = RawFinding(
        scanner="bandit",
        rule_id="B608",
        title="Hardcoded Sql Expressions",
        file="safe_query.py",
        line=2,
        end_line=2,
        severity="MEDIUM",
        confidence="LOW",
        category="sql_injection",
        cwe="CWE-89",
        message="Possible SQL injection vector.",
        code_snippet="2:     return db.execute('SELECT id FROM users WHERE username = ?', (name,))",
    )

    active, suppressed = correlate_and_validate(str(tmp_path), [rf], fp_path=None)
    assert len(suppressed) == 0
    assert len(active) == 1
    assert active[0].human_review_status == "Needs Human Triage (Likely FP)"
    assert "parameterized" in active[0].context_validation.lower()


def test_human_approved_false_positive_is_scoped_by_file_pattern(tmp_path):
    fp_file = tmp_path / "fp.json"
    fp_file.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "entries": [
                    {
                        "fp_id": "FP-TEST-01",
                        "status": "approved",
                        "scanner": "bandit",
                        "rule_id": "B101",
                        "file_pattern": "tests/*.py",
                        "approved_by": "security-reviewer",
                        "justification": "pytest assertions are expected in test files.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    in_tests = RawFinding(
        scanner="bandit",
        rule_id="B101",
        title="Assert Used",
        file="tests/test_example.py",
        line=10,
        end_line=10,
        severity="LOW",
        confidence="HIGH",
        category="assert_used",
        cwe="CWE-703",
        message="Use of assert detected.",
        code_snippet="10: assert resp.status_code == 200",
    )
    in_app = RawFinding(
        scanner="bandit",
        rule_id="B101",
        title="Assert Used",
        file="app.py",
        line=50,
        end_line=50,
        severity="LOW",
        confidence="HIGH",
        category="assert_used",
        cwe="CWE-703",
        message="Use of assert detected.",
        code_snippet="50: assert user.is_admin",
    )

    active, suppressed = correlate_and_validate(str(tmp_path), [in_tests, in_app], fp_path=str(fp_file))
    assert len(suppressed) == 1
    assert suppressed[0].file == "tests/test_example.py"
    assert suppressed[0].suppressed_by_fp_id == "FP-TEST-01"

    assert len(active) == 1
    assert active[0].file == "app.py"
    assert active[0].suppressed_by_fp_id is None


def test_graceful_handling_when_scanner_unavailable(tmp_path):
    sample = tmp_path / "app.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    with mock.patch("security_agent.scanners._find_tool", return_value=None):
        findings, status = run_semgrep(str(tmp_path), {"app.py": [1]})
        assert findings == []
        assert status.status == "unavailable"
        assert "app.py" in status.not_scanned

        b_findings, b_status = run_bandit(str(tmp_path), {"app.py": [1]})
        assert b_findings == []
        assert b_status.status == "unavailable"
        assert "app.py" in b_status.not_scanned


def test_cyberrange_ast_scanner_detects_changed_lines_only(tmp_path):
    sample = tmp_path / "demo.py"
    sample.write_text(
        "def safe_line():\n"
        "    return 1\n"
        "def risky(db, q):\n"
        "    return db.execute(f'SELECT * FROM users WHERE name = {q}')\n",
        encoding="utf-8",
    )

    # Line 2 changed only -> should NOT report line 4
    findings_unchanged, status_1 = run_cyberrange_ast_scanner(str(tmp_path), {"demo.py": [2]})
    assert status_1.status == "ok"
    assert findings_unchanged == []

    # Line 4 changed -> should report CR-SQLI-01
    findings_changed, status_2 = run_cyberrange_ast_scanner(str(tmp_path), {"demo.py": [4]})
    assert status_2.status == "ok"
    assert len(findings_changed) == 1
    assert findings_changed[0].rule_id == "CR-SQLI-01"


def test_write_reports_generates_markdown_and_json(tmp_path):
    raw = RawFinding(
        scanner="cyberrange-ast",
        rule_id="CR-CFG-01",
        title="Flask Debug Mode Hardcoded to True",
        file="app.py",
        line=12,
        end_line=12,
        severity="HIGH",
        confidence="HIGH",
        category="debug_mode",
        cwe="CWE-489",
        message="app.run(debug=True) exposes Werkzeug debugger.",
        code_snippet="12: app.run(debug=True)",
    )
    active, suppressed = correlate_and_validate(str(tmp_path), [raw], fp_path=None)

    report = ReviewReport(
        generated_at="2026-12-07T00:00:00+00:00",
        base_ref="origin/main",
        head_ref="HEAD",
        changed_files={"app.py": [12]},
        scanner_statuses=[
            ScannerStatus(scanner="bandit", status="ok", findings_count=0, details="Scanned 1 file."),
            ScannerStatus(
                scanner="semgrep",
                status="unavailable",
                findings_count=0,
                details="Semgrep CLI not installed.",
                not_scanned="Semgrep skipped for app.py",
            ),
        ],
        findings=active,
        suppressed_findings=suppressed,
    )

    md_path, json_path = write_reports(report, str(tmp_path / "out"))
    assert os.path.isfile(md_path)
    assert os.path.isfile(json_path)

    md_text = open(md_path, "r", encoding="utf-8").read()
    assert "SR-001" in md_text
    assert "STRIDE" in md_text
    assert "Human-in-the-Loop Policy" in md_text
    assert "Not scanned:" in md_text

    parsed = json.loads(open(json_path, "r", encoding="utf-8").read())
    assert parsed["summary"]["actionable_findings"] == 1
    assert parsed["findings"][0]["finding_id"] == "SR-001"
    assert parsed["findings"][0]["human_review_status"] == "Pending Human Review"
