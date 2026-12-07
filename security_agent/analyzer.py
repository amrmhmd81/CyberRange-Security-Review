import datetime
import fnmatch
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from .models import RawFinding, ValidatedFinding

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
CONFIDENCE_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

STRIDE_KNOWLEDGE: Dict[str, Dict[str, str]] = {
    "sql_injection": {
        "stride": "Tampering / Information Disclosure",
        "rationale": "Untrusted input alters SQL query syntax across the App-to-SQLite trust boundary (TB3), enabling unauthorized reads or data modification.",
        "impact": "Authentication bypass, extraction of user hashes/flags, or corruption of competition tables.",
        "remediation": "Use parameterized SQLite queries with '?' placeholders and tuple arguments; never interpolate user strings into SQL.",
    },
    "xss_ssti": {
        "stride": "Elevation of Privilege / Tampering",
        "rationale": "Unescaped output or dynamic Jinja2 template evaluation crosses the Browser-to-Server boundary (TB1), allowing script execution or server-side template evaluation.",
        "impact": "Victim session hijacking (XSS) or server-side code execution (SSTI).",
        "remediation": "Use static Jinja2 templates with autoescaping enabled, pass dynamic values strictly as context kwargs, and remove '|safe'.",
    },
    "mass_assignment": {
        "stride": "Elevation of Privilege",
        "rationale": "Binding client-supplied role parameters directly to database updates bypasses the Role Authorization boundary (TB2).",
        "impact": "Regular players can self-promote to admin or author privileges.",
        "remediation": "Remove 'role' from user-editable endpoints like /profile and restrict role changes to admin-only routes with allowlisted values.",
    },
    "path_traversal": {
        "stride": "Information Disclosure / Tampering",
        "rationale": "Unsanitized filenames cross the Host Filesystem trust boundary (TB3), escaping instance/uploads/.",
        "impact": "Arbitrary file read (e.g., app.py or cyberrange.sqlite) or arbitrary file overwrite on upload.",
        "remediation": "Sanitize filenames with werkzeug.utils.secure_filename(), enforce extension allowlists, and serve downloads via send_from_directory().",
    },
    "excessive_data_exposure": {
        "stride": "Information Disclosure",
        "rationale": "Returning full database rows (SELECT *) leaks internal secret fields (flag_hash, submitted_flag) across TB2.",
        "impact": "Offline flag cracking or theft of rival teams' solved flags.",
        "remediation": "Project only explicit public columns in SQL queries and enforce team membership / is_published=1 checks.",
    },
    "debug_mode": {
        "stride": "Information Disclosure / Elevation of Privilege",
        "rationale": "Flask debug=True exposes stack traces, source code, and the interactive Werkzeug debugger across TB1.",
        "impact": "Sensitive internal disclosure and potential remote code execution via debugger console.",
        "remediation": "Default debug=False and gate local debugging strictly behind an explicit environment variable.",
    },
    "hardcoded_secret": {
        "stride": "Spoofing",
        "rationale": "Static/hardcoded signing keys allow attackers to forge HMAC-signed Flask session cookies across TB1.",
        "impact": "Full account impersonation including administrator takeover.",
        "remediation": "Load SECRET_KEY from environment variables or a secrets manager (never commit static secrets).",
    },
    "vulnerable_dependency": {
        "stride": "Elevation of Privilege / Denial of Service",
        "rationale": "Known CVEs in third-party packages weaken the application runtime and framework trust layer.",
        "impact": "Exploitation of publicly disclosed library flaws in production.",
        "remediation": "Upgrade the affected package in requirements.txt to the patched version reported by pip-audit and re-run pytest.",
    },
    "assert_used": {
        "stride": "Denial of Service / Tampering",
        "rationale": "Python assert statements are stripped under python -O, bypassing runtime guards if used for security checks in production code.",
        "impact": "Security validation skipped when optimized bytecode is enabled (benign inside pytest tests/).",
        "remediation": "In production code, replace assert with explicit if/raise or abort() checks; in tests/, record as a human-approved false positive.",
    },
    "command_injection": {
        "stride": "Elevation of Privilege",
        "rationale": "Passing untrusted input to OS shell commands crosses the Host OS trust boundary (TB3).",
        "impact": "Arbitrary OS command execution on the server host.",
        "remediation": "Avoid shell=True; pass argument lists to subprocess.run() with strict input allowlisting.",
    },
    "code_security": {
        "stride": "Tampering",
        "rationale": "Static analyzer flagged a potentially unsafe coding pattern crossing an application trust boundary.",
        "impact": "Potential integrity, confidentiality, or availability degradation depending on reachability.",
        "remediation": "Review the flagged code context manually and apply defensive input validation or safe framework APIs.",
    },
}


def load_false_positives(fp_path: Optional[str]) -> List[Dict[str, Any]]:
    if not fp_path or not os.path.isfile(fp_path):
        return []
    try:
        with open(fp_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return [e for e in data.get("entries", []) if e.get("status") == "approved"]
    except (OSError, json.JSONDecodeError):
        return []


def _match_false_positive(
    finding: ValidatedFinding, fp_entries: List[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    today = datetime.date.today().isoformat()
    for entry in fp_entries:
        if entry.get("status") != "approved":
            continue
        expires_at = entry.get("expires_at")
        if expires_at and today > str(expires_at):
            continue
        file_pattern = entry.get("file_pattern", "")
        if file_pattern and not fnmatch.fnmatch(finding.file, file_pattern):
            continue
        rule_id = entry.get("rule_id")
        if rule_id and rule_id not in finding.rule_ids:
            continue
        scanner = entry.get("scanner")
        if scanner and scanner not in finding.sources:
            continue
        line_range = entry.get("line_range")
        if line_range and len(line_range) == 2:
            if not (int(line_range[0]) <= finding.line_start <= int(line_range[1])):
                continue
        code_contains = entry.get("code_contains")
        if code_contains and code_contains not in finding.code_snippet:
            continue
        return entry
    return None


def _contextual_validate(
    repo_root: str, file_path: str, line_start: int, category: str, snippet: str
) -> Tuple[bool, str]:
    """Inspect surrounding code context to distinguish actionable issues from likely false positives.

    Returns (is_likely_fp, explanation).
    """
    is_test_file = file_path.startswith("tests/") or os.path.basename(file_path).startswith("test_")
    if is_test_file and category in ("assert_used", "hardcoded_secret"):
        return (
            True,
            f"Contextual check: '{file_path}' is a test module; flagged {category} pattern is expected in pytest fixtures/assertions.",
        )

    abs_path = os.path.join(repo_root, file_path)
    context_block = snippet
    if os.path.isfile(abs_path):
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            start = max(0, line_start - 6)
            end = min(len(lines), line_start + 5)
            context_block = "".join(lines[start:end])
        except OSError:
            pass

    if category == "sql_injection":
        if "?" in context_block and "%" not in snippet and "f\"" not in snippet and "f'" not in snippet:
            return (
                True,
                "Contextual check: Surrounding query uses parameterized '?' placeholders without string interpolation (likely false positive).",
            )
        return (
            False,
            "Contextual check: Dynamic string formatting/interpolation detected near SQL execution without parameter binding (actionable).",
        )

    if category == "path_traversal":
        if "secure_filename" in context_block or "send_from_directory" in context_block:
            return (
                True,
                "Contextual check: Path access is guarded by secure_filename() / send_from_directory() in local context (likely false positive).",
            )
        return (
            False,
            "Contextual check: File path construction lacks secure_filename() or safe base-directory enforcement (actionable).",
        )

    if category == "debug_mode":
        if "os.environ.get" in context_block and "debug=True" not in snippet:
            return (
                True,
                "Contextual check: Debug mode is controlled via environment variable rather than hardcoded True (likely false positive).",
            )
        return (
            False,
            "Contextual check: Flask debug=True is enabled directly, exposing Werkzeug debugger on errors (actionable).",
        )

    return (
        False,
        "Contextual check: Verified in changed PR lines with no local neutralizing guard detected (actionable; requires human confirmation).",
    )


def correlate_and_validate(
    repo_root: str,
    raw_findings: List[RawFinding],
    fp_path: Optional[str] = None,
) -> Tuple[List[ValidatedFinding], List[ValidatedFinding]]:
    """Correlate duplicate/related raw findings, validate in code context, map to STRIDE, and apply FP registry."""
    fp_entries = load_false_positives(fp_path)

    # Group findings on same file + same category within +/- 3 lines
    clusters: List[List[RawFinding]] = []
    for rf in sorted(raw_findings, key=lambda x: (x.file, x.category, x.line)):
        placed = False
        for cluster in clusters:
            rep = cluster[0]
            if rep.file == rf.file and rep.category == rf.category and abs(rep.line - rf.line) <= 3:
                cluster.append(rf)
                placed = True
                break
        if not placed:
            clusters.append([rf])

    active_findings: List[ValidatedFinding] = []
    suppressed_findings: List[ValidatedFinding] = []

    for idx, cluster in enumerate(clusters, start=1):
        rep = max(cluster, key=lambda x: SEVERITY_RANK.get(x.severity, 0))
        sources = sorted({r.scanner for r in cluster})
        rule_ids = sorted({r.rule_id for r in cluster})
        line_start = min(r.line for r in cluster)
        line_end = max(r.end_line for r in cluster)
        lines_label = f"{line_start}" if line_start == line_end else f"{line_start}-{line_end}"

        # Multi-scanner correlation boosts confidence
        max_conf = max(cluster, key=lambda x: CONFIDENCE_RANK.get(x.confidence, 1)).confidence
        if len(sources) >= 2:
            max_conf = "HIGH"

        kb = STRIDE_KNOWLEDGE.get(rep.category, STRIDE_KNOWLEDGE["code_security"])
        is_likely_fp, ctx_note = _contextual_validate(
            repo_root, rep.file, line_start, rep.category, rep.code_snippet
        )

        combined_messages = " | ".join(sorted({f"[{r.scanner}:{r.rule_id}] {r.message}" for r in cluster}))
        if len(sources) >= 2:
            combined_messages = f"Correlated across {len(sources)} scanners ({', '.join(sources)}). " + combined_messages

        review_status = (
            "Needs Human Triage (Likely FP)" if is_likely_fp else "Pending Human Review"
        )
        vf = ValidatedFinding(
            finding_id=f"SR-{idx:03d}",
            title=rep.title,
            file=rep.file,
            lines=lines_label,
            line_start=line_start,
            line_end=line_end,
            severity=rep.severity,
            confidence=max_conf,
            category=rep.category,
            cwe=rep.cwe,
            stride=kb["stride"],
            stride_rationale=kb["rationale"],
            sources=sources,
            rule_ids=rule_ids,
            evidence=combined_messages,
            code_snippet=rep.code_snippet,
            context_validation=ctx_note,
            potential_impact=kb["impact"],
            recommended_remediation=kb["remediation"],
            human_review_status=review_status,
        )

        matched_fp = _match_false_positive(vf, fp_entries)
        if matched_fp:
            vf.human_review_status = (
                f"Suppressed (Human-Approved FP: {matched_fp['fp_id']} by {matched_fp.get('approved_by', 'reviewer')})"
            )
            vf.suppressed_by_fp_id = matched_fp["fp_id"]
            vf.context_validation += f" Matched human-approved FP record {matched_fp['fp_id']}: {matched_fp.get('justification', '')}"
            suppressed_findings.append(vf)
        else:
            active_findings.append(vf)

    # Sort actionable findings by severity descending, then file & line
    active_findings.sort(
        key=lambda f: (
            "Likely FP" in f.human_review_status,
            -SEVERITY_RANK.get(f.severity, 0),
            f.file,
            f.line_start,
        )
    )
    return active_findings, suppressed_findings
