import argparse
import datetime
import os
import sys
from typing import Dict, List

from .analyzer import correlate_and_validate
from .diff_parser import get_pr_changed_lines
from .models import ReviewReport
from .reporter import write_reports
from .scanners import (
    run_bandit,
    run_cyberrange_ast_scanner,
    run_pip_audit,
    run_semgrep,
)


def build_report(
    repo_root: str,
    base_ref: str,
    head_ref: str,
    fp_file: str,
    changed_files_override: Dict[str, List[int]] = None,
) -> ReviewReport:
    changed_files = (
        changed_files_override
        if changed_files_override is not None
        else get_pr_changed_lines(repo_root, base_ref, head_ref)
    )

    raw_findings = []
    scanner_statuses = []

    for runner in (run_bandit, run_semgrep, run_pip_audit, run_cyberrange_ast_scanner):
        findings, status = runner(repo_root, changed_files)
        raw_findings.extend(findings)
        scanner_statuses.append(status)

    active, suppressed = correlate_and_validate(repo_root, raw_findings, fp_path=fp_file)

    return ReviewReport(
        generated_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        base_ref=base_ref,
        head_ref=head_ref,
        changed_files=changed_files,
        scanner_statuses=scanner_statuses,
        findings=active,
        suppressed_findings=suppressed,
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="CyberRange PR-Scoped Security Review Agent (read-only advisory tool)."
    )
    parser.add_argument("--repo-root", default=".", help="Path to git repository root.")
    parser.add_argument("--base", default="HEAD~1", help="Base git ref for PR diff.")
    parser.add_argument("--head", default="HEAD", help="Head git ref for PR diff.")
    parser.add_argument("--out-dir", default="security_reports", help="Directory for Markdown/JSON reports.")
    parser.add_argument(
        "--fp-file",
        default=os.path.join("security_agent", "false_positives.json"),
        help="Path to human-approved false-positive registry JSON.",
    )
    args = parser.parse_args(argv)

    repo_root = os.path.abspath(args.repo_root)
    fp_path = args.fp_file if os.path.isabs(args.fp_file) else os.path.join(repo_root, args.fp_file)
    out_dir = args.out_dir if os.path.isabs(args.out_dir) else os.path.join(repo_root, args.out_dir)

    report = build_report(repo_root=repo_root, base_ref=args.base, head_ref=args.head, fp_file=fp_path)
    md_path, json_path = write_reports(report, out_dir)

    print(f"[security_agent] Markdown report written to: {md_path}")
    print(f"[security_agent] JSON report written to:     {json_path}")
    print(
        f"[security_agent] Actionable={len(report.findings)}, "
        f"Suppressed(FP)={len(report.suppressed_findings)}"
    )
    # Advisory tool: always exit 0 on completed scan so human reviewers inspect the report & decide.
    return 0


if __name__ == "__main__":
    sys.exit(main())
