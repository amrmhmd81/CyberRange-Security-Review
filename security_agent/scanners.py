import ast
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Set, Tuple

from .diff_parser import normalize_rel_path
from .models import RawFinding, ScannerStatus

BANDIT_CATEGORY_MAP = {
    "B608": ("sql_injection", "CWE-89"),
    "B201": ("debug_mode", "CWE-489"),
    "B105": ("hardcoded_secret", "CWE-798"),
    "B106": ("hardcoded_secret", "CWE-798"),
    "B107": ("hardcoded_secret", "CWE-798"),
    "B101": ("assert_used", "CWE-703"),
    "B701": ("xss_ssti", "CWE-79"),
    "B702": ("xss_ssti", "CWE-79"),
    "B303": ("weak_crypto", "CWE-327"),
    "B304": ("weak_crypto", "CWE-327"),
    "B324": ("weak_crypto", "CWE-327"),
    "B602": ("command_injection", "CWE-78"),
    "B605": ("command_injection", "CWE-78"),
    "B104": ("insecure_binding", "CWE-605"),
}


def _find_tool(name: str) -> Optional[str]:
    """Locate a scanner CLI in PATH or alongside the active Python interpreter."""
    found = shutil.which(name)
    if found:
        return found
    return shutil.which(name, path=os.path.dirname(sys.executable))


def _line_in_scope(line: int, changed_lines: Set[int], tolerance: int = 1) -> bool:
    if not changed_lines:
        return False
    return any((line + offset) in changed_lines for offset in range(-tolerance, tolerance + 1))


def _read_snippet(repo_root: str, rel_path: str, line: int, radius: int = 2) -> str:
    abs_path = os.path.join(repo_root, rel_path)
    if not os.path.isfile(abs_path):
        return ""
    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
            all_lines = fh.readlines()
    except OSError:
        return ""
    start = max(1, line - radius)
    end = min(len(all_lines), line + radius)
    return "".join(f"{idx}: {all_lines[idx - 1]}" for idx in range(start, end + 1)).rstrip()


def run_bandit(repo_root: str, changed_files: Dict[str, List[int]]) -> Tuple[List[RawFinding], ScannerStatus]:
    """Run Bandit on changed Python files and filter results to changed lines."""
    py_files = [f for f in changed_files if f.endswith(".py") and os.path.isfile(os.path.join(repo_root, f))]
    if not py_files:
        return [], ScannerStatus(
            scanner="bandit",
            status="skipped",
            findings_count=0,
            details="No Python files changed in PR diff.",
        )

    bandit_bin = _find_tool("bandit")
    if not bandit_bin:
        return [], ScannerStatus(
            scanner="bandit",
            status="unavailable",
            findings_count=0,
            details="Bandit CLI not installed in PATH.",
            not_scanned=f"Python SAST (Bandit) skipped for: {', '.join(py_files)}",
        )

    cmd = [bandit_bin, "-f", "json", "-q"] + py_files
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except Exception as exc:
        return [], ScannerStatus(
            scanner="bandit",
            status="error",
            findings_count=0,
            details=f"Bandit execution failed: {exc}",
            not_scanned=f"Python SAST (Bandit) failed for: {', '.join(py_files)}",
        )

    # Bandit returns exit code 0 (no issues) or 1 (issues found); >1 indicates error
    if proc.returncode not in (0, 1):
        return [], ScannerStatus(
            scanner="bandit",
            status="error",
            findings_count=0,
            details=f"Bandit exited with code {proc.returncode}: {proc.stderr.strip()[:300]}",
            not_scanned=f"Python SAST (Bandit) failed for: {', '.join(py_files)}",
        )

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return [], ScannerStatus(
            scanner="bandit",
            status="error",
            findings_count=0,
            details=f"Failed to parse Bandit JSON output: {exc}",
            not_scanned=f"Python SAST (Bandit) parse error for: {', '.join(py_files)}",
        )

    findings: List[RawFinding] = []
    for item in payload.get("results", []):
        rel_path = normalize_rel_path(item.get("filename", ""))
        line_no = int(item.get("line_number", 1))
        changed_set = set(changed_files.get(rel_path, []))
        if not _line_in_scope(line_no, changed_set):
            continue

        rule_id = item.get("test_id", "BANDIT")
        category, default_cwe = BANDIT_CATEGORY_MAP.get(rule_id, ("code_security", "CWE-693"))
        cwe_obj = item.get("issue_cwe") or {}
        cwe = f"CWE-{cwe_obj['id']}" if cwe_obj.get("id") else default_cwe

        findings.append(
            RawFinding(
                scanner="bandit",
                rule_id=rule_id,
                title=item.get("test_name", rule_id).replace("_", " ").title(),
                file=rel_path,
                line=line_no,
                end_line=int(item.get("end_col_offset") and line_no or line_no),
                severity=str(item.get("issue_severity", "MEDIUM")).upper(),
                confidence=str(item.get("issue_confidence", "MEDIUM")).upper(),
                category=category,
                cwe=cwe,
                message=item.get("issue_text", ""),
                code_snippet=_read_snippet(repo_root, rel_path, line_no),
                raw_metadata={"more_info": item.get("more_info", "")},
            )
        )

    return findings, ScannerStatus(
        scanner="bandit",
        status="ok",
        findings_count=len(findings),
        details=f"Scanned {len(py_files)} changed Python file(s).",
    )


def run_semgrep(repo_root: str, changed_files: Dict[str, List[int]]) -> Tuple[List[RawFinding], ScannerStatus]:
    """Run Semgrep on changed Python/HTML files if installed; degrade gracefully if unavailable."""
    targets = [
        f
        for f in changed_files
        if f.endswith((".py", ".html", ".yml", ".yaml")) and os.path.isfile(os.path.join(repo_root, f))
    ]
    if not targets:
        return [], ScannerStatus(
            scanner="semgrep",
            status="skipped",
            findings_count=0,
            details="No supported source files changed in PR diff.",
        )

    semgrep_bin = _find_tool("semgrep")
    if not semgrep_bin:
        return [], ScannerStatus(
            scanner="semgrep",
            status="unavailable",
            findings_count=0,
            details="Semgrep CLI not installed in PATH.",
            not_scanned=f"Semgrep pattern rules skipped for: {', '.join(targets)}",
        )

    cmd = [semgrep_bin, "--config", "p/python", "--config", "p/flask", "--json", "--quiet"] + targets
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except Exception as exc:
        return [], ScannerStatus(
            scanner="semgrep",
            status="error",
            findings_count=0,
            details=f"Semgrep execution failed: {exc}",
            not_scanned=f"Semgrep rules failed for: {', '.join(targets)}",
        )

    if proc.returncode not in (0, 1):
        return [], ScannerStatus(
            scanner="semgrep",
            status="error",
            findings_count=0,
            details=f"Semgrep exited with code {proc.returncode}: {proc.stderr.strip()[:300]}",
            not_scanned=f"Semgrep rules failed for: {', '.join(targets)}",
        )

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return [], ScannerStatus(
            scanner="semgrep",
            status="error",
            findings_count=0,
            details=f"Failed to parse Semgrep JSON output: {exc}",
            not_scanned=f"Semgrep JSON parse failed for: {', '.join(targets)}",
        )

    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    findings: List[RawFinding] = []
    for item in payload.get("results", []):
        rel_path = normalize_rel_path(item.get("path", ""))
        start_line = int((item.get("start") or {}).get("line", 1))
        end_line = int((item.get("end") or {}).get("line", start_line))
        changed_set = set(changed_files.get(rel_path, []))
        if not any(_line_in_scope(ln, changed_set) for ln in range(start_line, end_line + 1)):
            continue

        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        check_id = item.get("check_id", "semgrep-rule")
        cwe_list = meta.get("cwe") or []
        cwe = cwe_list[0].split(":")[0] if cwe_list else "CWE-693"
        category = _infer_category(check_id + " " + extra.get("message", ""))

        findings.append(
            RawFinding(
                scanner="semgrep",
                rule_id=check_id,
                title=check_id.split(".")[-1].replace("-", " ").replace("_", " ").title(),
                file=rel_path,
                line=start_line,
                end_line=end_line,
                severity=sev_map.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM"),
                confidence=str(meta.get("confidence", "MEDIUM")).upper(),
                category=category,
                cwe=cwe,
                message=extra.get("message", ""),
                code_snippet=_read_snippet(repo_root, rel_path, start_line),
            )
        )

    return findings, ScannerStatus(
        scanner="semgrep",
        status="ok",
        findings_count=len(findings),
        details=f"Scanned {len(targets)} changed file(s).",
    )


def run_pip_audit(repo_root: str, changed_files: Dict[str, List[int]]) -> Tuple[List[RawFinding], ScannerStatus]:
    """Run pip-audit when requirements.txt is modified in the PR."""
    req_rel = "requirements.txt"
    if req_rel not in changed_files:
        return [], ScannerStatus(
            scanner="pip-audit",
            status="skipped",
            findings_count=0,
            details="requirements.txt was not modified in this PR.",
        )

    pip_audit_bin = _find_tool("pip-audit")
    if not pip_audit_bin:
        return [], ScannerStatus(
            scanner="pip-audit",
            status="unavailable",
            findings_count=0,
            details="pip-audit CLI not installed in PATH.",
            not_scanned="Dependency vulnerability audit (pip-audit) skipped for requirements.txt.",
        )

    req_abs = os.path.join(repo_root, req_rel)
    try:
        proc = subprocess.run(
            [pip_audit_bin, "-r", req_abs, "-f", "json"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
        )
    except Exception as exc:
        return [], ScannerStatus(
            scanner="pip-audit",
            status="error",
            findings_count=0,
            details=f"pip-audit execution failed: {exc}",
            not_scanned="Dependency vulnerability audit (pip-audit) failed for requirements.txt.",
        )

    if proc.returncode not in (0, 1):
        return [], ScannerStatus(
            scanner="pip-audit",
            status="error",
            findings_count=0,
            details=f"pip-audit exited with code {proc.returncode}: {proc.stderr.strip()[:300]}",
            not_scanned="Dependency vulnerability audit (pip-audit) failed for requirements.txt.",
        )

    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return [], ScannerStatus(
            scanner="pip-audit",
            status="error",
            findings_count=0,
            details=f"Failed to parse pip-audit JSON output: {exc}",
            not_scanned="Dependency vulnerability audit (pip-audit) parse error.",
        )

    # Map package names to line numbers in requirements.txt
    pkg_lines: Dict[str, int] = {}
    with open(req_abs, "r", encoding="utf-8", errors="replace") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            pkg = re.split(r"[=<>!~\s]", raw_line.strip())[0].lower()
            if pkg:
                pkg_lines[pkg] = idx

    changed_set = set(changed_files.get(req_rel, []))
    findings: List[RawFinding] = []
    for dep in payload.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        pkg_name = dep.get("name", "unknown")
        line_no = pkg_lines.get(pkg_name.lower(), 1)
        if not _line_in_scope(line_no, changed_set, tolerance=2):
            continue
        for v in vulns:
            vuln_id = v.get("id", "CVE-UNKNOWN")
            fix_versions = ", ".join(v.get("fix_versions") or []) or "upgrade to latest patched release"
            findings.append(
                RawFinding(
                    scanner="pip-audit",
                    rule_id=vuln_id,
                    title=f"Vulnerable Dependency: {pkg_name}=={dep.get('version')} ({vuln_id})",
                    file=req_rel,
                    line=line_no,
                    end_line=line_no,
                    severity="HIGH",
                    confidence="HIGH",
                    category="vulnerable_dependency",
                    cwe="CWE-1395",
                    message=f"{v.get('description', 'Known vulnerability in pinned dependency.')} Fix versions: {fix_versions}",
                    code_snippet=_read_snippet(repo_root, req_rel, line_no, radius=1),
                )
            )

    return findings, ScannerStatus(
        scanner="pip-audit",
        status="ok",
        findings_count=len(findings),
        details="Audited changed dependencies in requirements.txt.",
    )


def run_cyberrange_ast_scanner(
    repo_root: str, changed_files: Dict[str, List[int]]
) -> Tuple[List[RawFinding], ScannerStatus]:
    """Domain-aware Python AST & pattern scanner tailored to Flask / CyberRange security risks."""
    py_files = [
        f
        for f in changed_files
        if f.endswith(".py")
        and not f.startswith("security_agent/")
        and os.path.isfile(os.path.join(repo_root, f))
    ]
    if not py_files:
        return [], ScannerStatus(
            scanner="cyberrange-ast",
            status="skipped",
            findings_count=0,
            details="No application Python files changed in PR diff.",
        )

    findings: List[RawFinding] = []
    for rel_path in py_files:
        abs_path = os.path.join(repo_root, rel_path)
        changed_set = set(changed_files.get(rel_path, []))
        try:
            with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
                source = fh.read()
        except OSError:
            continue

        lines = source.splitlines()
        # Line-level Flask/CyberRange security heuristics on changed lines only
        for ln in sorted(changed_set):
            if ln < 1 or ln > len(lines):
                continue
            code = lines[ln - 1]
            if "|safe" in code and "render_template" in source:
                findings.append(
                    RawFinding(
                        scanner="cyberrange-ast",
                        rule_id="CR-XSS-01",
                        title="Jinja2 |safe Filter Disables HTML Autoescaping",
                        file=rel_path,
                        line=ln,
                        end_line=ln,
                        severity="HIGH",
                        confidence="HIGH",
                        category="xss_ssti",
                        cwe="CWE-79",
                        message="Usage of '|safe' disables Jinja2 autoescaping and can introduce Stored/Reflected XSS.",
                        code_snippet=_read_snippet(repo_root, rel_path, ln),
                    )
                )
            if re.search(r"UPDATE\s+users\s+SET\s+role\s*=", code, re.IGNORECASE):
                findings.append(
                    RawFinding(
                        scanner="cyberrange-ast",
                        rule_id="CR-AUTHZ-01",
                        title="Direct User Role Update (Potential Mass Assignment)",
                        file=rel_path,
                        line=ln,
                        end_line=ln,
                        severity="CRITICAL",
                        confidence="MEDIUM",
                        category="mass_assignment",
                        cwe="CWE-915",
                        message="Direct SQL update to users.role detected; verify strict admin-only authorization and disallow self-promotion.",
                        code_snippet=_read_snippet(repo_root, rel_path, ln),
                    )
                )
            if "os.path.join" in code and ("UPLOAD_FOLDER" in code or "send_file" in "\n".join(lines[max(0, ln - 2) : ln + 3])):
                if "secure_filename" not in "\n".join(lines[max(0, ln - 4) : ln + 2]):
                    findings.append(
                        RawFinding(
                            scanner="cyberrange-ast",
                            rule_id="CR-PATH-01",
                            title="Potential Path Traversal via os.path.join Without Filename Sanitization",
                            file=rel_path,
                            line=ln,
                            end_line=ln,
                            severity="CRITICAL",
                            confidence="HIGH",
                            category="path_traversal",
                            cwe="CWE-22",
                            message="os.path.join used with upload path without secure_filename() or send_from_directory().",
                            code_snippet=_read_snippet(repo_root, rel_path, ln),
                        )
                    )
            if re.search(r"SELECT\s+\*\s+FROM\s+challenges", code, re.IGNORECASE) and "api_" in "\n".join(lines[max(0, ln - 5) : ln + 2]):
                findings.append(
                    RawFinding(
                        scanner="cyberrange-ast",
                        rule_id="CR-API-01",
                        title="Overly Broad SELECT * on challenges in API Handler",
                        file=rel_path,
                        line=ln,
                        end_line=ln,
                        severity="HIGH",
                        confidence="HIGH",
                        category="excessive_data_exposure",
                        cwe="CWE-200",
                        message="SELECT * on challenges inside an API endpoint risks exposing flag_hash and unpublished rows.",
                        code_snippet=_read_snippet(repo_root, rel_path, ln),
                    )
                )

        # AST-based checks for SQL formatting and Flask debug=True
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "execute":
                ln = getattr(node, "lineno", 0)
                if not _line_in_scope(ln, changed_set):
                    continue
                if node.args and isinstance(node.args[0], (ast.JoinedStr, ast.BinOp)):
                    findings.append(
                        RawFinding(
                            scanner="cyberrange-ast",
                            rule_id="CR-SQLI-01",
                            title="Dynamic SQL Query Construction in execute()",
                            file=rel_path,
                            line=ln,
                            end_line=ln,
                            severity="CRITICAL",
                            confidence="HIGH",
                            category="sql_injection",
                            cwe="CWE-89",
                            message="SQL query passed to execute() is built with f-string or string formatting instead of '?' placeholders.",
                            code_snippet=_read_snippet(repo_root, rel_path, ln),
                        )
                    )
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "run":
                ln = getattr(node, "lineno", 0)
                if not _line_in_scope(ln, changed_set):
                    continue
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            RawFinding(
                                scanner="cyberrange-ast",
                                rule_id="CR-CFG-01",
                                title="Flask Debug Mode Hardcoded to True",
                                file=rel_path,
                                line=ln,
                                end_line=ln,
                                severity="HIGH",
                                confidence="HIGH",
                                category="debug_mode",
                                cwe="CWE-489",
                                message="app.run(debug=True) exposes the interactive Werkzeug debugger and stack traces.",
                                code_snippet=_read_snippet(repo_root, rel_path, ln),
                            )
                        )

    return findings, ScannerStatus(
        scanner="cyberrange-ast",
        status="ok",
        findings_count=len(findings),
        details=f"Scanned {len(py_files)} changed Python file(s) with Flask/CyberRange AST rules.",
    )


def _infer_category(text: str) -> str:
    low = text.lower()
    if "sql" in low:
        return "sql_injection"
    if "template" in low or "xss" in low or "safe" in low or "autoescape" in low:
        return "xss_ssti"
    if "traversal" in low or "send-file" in low or "path" in low:
        return "path_traversal"
    if "debug" in low:
        return "debug_mode"
    if "secret" in low or "password" in low or "hardcoded" in low:
        return "hardcoded_secret"
    if "csrf" in low:
        return "csrf"
    if "command" in low or "subprocess" in low or "shell" in low:
        return "command_injection"
    return "code_security"
