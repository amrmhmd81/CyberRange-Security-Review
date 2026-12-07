import json
import os
from typing import Tuple

from .models import ReviewReport


def render_markdown(report: ReviewReport) -> str:
    data = report.to_dict()
    summary = data["summary"]
    lines = [
        "# CyberRange Security Review Agent — PR Security Report",
        "",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **PR Diff Scope:** `{report.base_ref}...{report.head_ref}`",
        f"- **Changed Files Reviewed:** `{summary['changed_files_count'] if 'changed_files_count' in summary else len(report.changed_files)}`",
        f"- **Actionable Findings:** `{summary['actionable_findings']}` | **Likely False Positives:** `{summary['likely_false_positives']}` | **Human-Approved Suppressed FPs:** `{summary['suppressed_human_approved_fps']}`",
        f"- **Human-in-the-Loop Policy:** {report.human_in_the_loop_policy}",
        "",
        "---",
        "",
        "## 1. Scanner Execution & Coverage Status",
        "",
        "| Scanner | Status | Findings (In PR Scope) | Details / What Was Not Scanned |",
        "|---|---|---|---|",
    ]
    for st in report.scanner_statuses:
        detail = st.details
        if st.not_scanned:
            detail = f"{detail} **Not scanned:** {st.not_scanned}"
        lines.append(f"| `{st.scanner}` | **{st.status.upper()}** | {st.findings_count} | {detail} |")

    lines.extend(["", "## 2. Changed Files & Lines Analyzed", ""])
    if not report.changed_files:
        lines.append("_No changed files detected in the specified diff range._")
    else:
        for rel_file, changed_lns in sorted(report.changed_files.items()):
            preview = ", ".join(str(x) for x in changed_lns[:15])
            if len(changed_lns) > 15:
                preview += f", ... (+{len(changed_lns) - 15} more)"
            lines.append(f"- `{rel_file}` (lines: {preview})")

    lines.extend(["", "---", "", "## 3. Findings Requiring Human Review", ""])
    if not report.findings:
        lines.append("No actionable security findings detected in the changed PR lines.")
    else:
        for f in report.findings:
            lines.extend(
                [
                    f"### {f.finding_id}: {f.title}",
                    f"- **File & Line(s):** `{f.file}` (line {f.lines})",
                    f"- **Severity / Confidence:** **{f.severity}** / **{f.confidence}**",
                    f"- **Category / CWE:** `{f.category}` (`{f.cwe}`)",
                    f"- **STRIDE Mapping:** **{f.stride}** — {f.stride_rationale}",
                    f"- **Correlated Scanners / Rules:** `{', '.join(f.sources)}` (`{', '.join(f.rule_ids)}`)",
                    f"- **Evidence & Explanation:** {f.evidence}",
                    f"- **Contextual Validation:** {f.context_validation}",
                    f"- **Potential Impact:** {f.potential_impact}",
                    f"- **Recommended Remediation:** {f.recommended_remediation}",
                    f"- **Human-Review Status:** `{f.human_review_status}`",
                    "",
                ]
            )
            if f.code_snippet:
                lines.extend(["```python", f.code_snippet, "```", ""])

    lines.extend(["---", "", "## 4. Suppressed Findings (Human-Approved False Positives)", ""])
    if not report.suppressed_findings:
        lines.append("_None suppressed in this PR._")
    else:
        lines.extend(
            [
                "| Finding ID | FP Record | File & Line | Rule(s) | Status & Justification |",
                "|---|---|---|---|---|",
            ]
        )
        for sf in report.suppressed_findings:
            lines.append(
                f"| `{sf.finding_id}` | `{sf.suppressed_by_fp_id}` | `{sf.file}:{sf.lines}` | `{', '.join(sf.rule_ids)}` | {sf.human_review_status} |"
            )

    lines.append("")
    return "\n".join(lines)


def write_reports(report: ReviewReport, out_dir: str) -> Tuple[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "security_review_report.json")
    md_path = os.path.join(out_dir, "security_review_report.md")

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(report.to_dict(), jf, indent=2)

    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write(render_markdown(report))

    return md_path, json_path
