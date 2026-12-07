import os
import re
import subprocess
from typing import Dict, List, Set

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def normalize_rel_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def parse_unified_diff(diff_text: str) -> Dict[str, Set[int]]:
    """Parse `git diff --unified=0` output into {relative_file_path: {added_or_modified_line_numbers}}."""
    changed: Dict[str, Set[int]] = {}
    current_file = None

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = normalize_rel_path(line[6:].strip())
            changed.setdefault(current_file, set())
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file and line.startswith("@@ "):
            match = HUNK_RE.match(line)
            if not match:
                continue
            start_line = int(match.group(1))
            count = int(match.group(2)) if match.group(2) is not None else 1
            if count == 0:
                # Pure deletion hunk: anchor at start_line so adjacent context is aware
                changed[current_file].add(max(1, start_line))
            else:
                for ln in range(start_line, start_line + count):
                    changed[current_file].add(ln)

    return changed


def get_pr_changed_lines(repo_root: str, base_ref: str, head_ref: str) -> Dict[str, List[int]]:
    """Return sorted changed line numbers per changed file between base_ref and head_ref."""
    cmd = ["git", "diff", "--unified=0", "--no-color", f"{base_ref}...{head_ref}"]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if proc.returncode != 0:
        # Fallback to direct two-dot diff (e.g., shallow clone or single-commit comparison)
        cmd_fallback = ["git", "diff", "--unified=0", "--no-color", base_ref, head_ref]
        proc = subprocess.run(
            cmd_fallback,
            cwd=repo_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff failed ({proc.returncode}): {proc.stderr.strip()}")

    parsed = parse_unified_diff(proc.stdout)
    # Keep only files that currently exist on disk in repo_root
    existing: Dict[str, List[int]] = {}
    for rel_path, lines in parsed.items():
        abs_path = os.path.join(repo_root, rel_path)
        if os.path.isfile(abs_path):
            existing[rel_path] = sorted(lines)
    return existing
