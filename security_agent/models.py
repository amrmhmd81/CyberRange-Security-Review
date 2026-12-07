from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class RawFinding:
    """Normalized output emitted by any individual security scanner before correlation."""

    scanner: str
    rule_id: str
    title: str
    file: str
    line: int
    end_line: int
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence: str  # HIGH, MEDIUM, LOW
    category: str
    cwe: str
    message: str
    code_snippet: str = ""
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ValidatedFinding:
    """Correlated, context-validated finding included in final Markdown & JSON reports."""

    finding_id: str
    title: str
    file: str
    lines: str
    line_start: int
    line_end: int
    severity: str
    confidence: str
    category: str
    cwe: str
    stride: str
    stride_rationale: str
    sources: List[str]
    rule_ids: List[str]
    evidence: str
    code_snippet: str
    context_validation: str
    potential_impact: str
    recommended_remediation: str
    human_review_status: str  # Pending Human Review | Needs Human Triage (Likely FP) | Suppressed (Human-Approved FP)
    suppressed_by_fp_id: Optional[str] = None
    ai_note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScannerStatus:
    """Execution status of each integrated security tool for graceful error reporting."""

    scanner: str
    status: str  # ok | unavailable | error | skipped
    findings_count: int = 0
    details: str = ""
    not_scanned: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReviewReport:
    """Top-level report structure exported to JSON and Markdown."""

    generated_at: str
    base_ref: str
    head_ref: str
    changed_files: Dict[str, List[int]]
    scanner_statuses: List[ScannerStatus]
    findings: List[ValidatedFinding]
    suppressed_findings: List[ValidatedFinding]
    human_in_the_loop_policy: str = (
        "Read-only advisory review. Human reviewer approval is mandatory; "
        "this agent never modifies, commits, or merges source code."
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "base_ref": self.base_ref,
            "head_ref": self.head_ref,
            "human_in_the_loop_policy": self.human_in_the_loop_policy,
            "scope": {
                "changed_files_count": len(self.changed_files),
                "changed_files": self.changed_files,
            },
            "summary": {
                "actionable_findings": len(
                    [f for f in self.findings if "Likely FP" not in f.human_review_status]
                ),
                "likely_false_positives": len(
                    [f for f in self.findings if "Likely FP" in f.human_review_status]
                ),
                "suppressed_human_approved_fps": len(self.suppressed_findings),
                "scanners_ok": len([s for s in self.scanner_statuses if s.status == "ok"]),
                "scanners_with_issues": len(
                    [s for s in self.scanner_statuses if s.status in ("unavailable", "error")]
                ),
            },
            "scanner_statuses": [s.to_dict() for s in self.scanner_statuses],
            "findings": [f.to_dict() for f in self.findings],
            "suppressed_findings": [f.to_dict() for f in self.suppressed_findings],
        }
