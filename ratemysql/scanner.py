"""File and directory scanner that applies static SQL security rules."""

import fnmatch
import os
from pathlib import Path
from typing import Dict, List, Optional, Set
from ratemysql.models import Category, Finding, Rule, ScanReport, Severity
from ratemysql.rules import get_all_rules
from ratemysql.scorer import calculate_score_report

IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "vendor",
    ".idea",
    ".vscode",
}

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB limit to skip large binary/dump blobs


def _matches_any_pattern(filename: str, patterns: List[str]) -> bool:
    name_lower = filename.lower()
    for pattern in patterns:
        if fnmatch.fnmatch(name_lower, pattern.lower()):
            return True
    return False


def _is_comment_line(line: str, filename: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    lower_name = filename.lower()
    if lower_name.endswith(".sql"):
        return stripped.startswith("--") or stripped.startswith("/*")
    if lower_name.endswith((".py", ".yml", ".yaml", ".cnf", ".ini", ".conf", ".toml", ".properties")) or ".env" in lower_name:
        return stripped.startswith("#") or stripped.startswith(";")
    if lower_name.endswith((".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".cs", ".php")):
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    return False


def collect_target_files(target_path: str, extra_ignore: Optional[List[str]] = None) -> List[Path]:
    """Walk target path and collect candidate files for scanning."""
    root = Path(target_path).resolve()
    ignore_set = set(IGNORED_DIRS)
    if extra_ignore:
        ignore_set.update(extra_ignore)

    if root.is_file():
        return [root]

    collected: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames
            if d not in ignore_set and not d.endswith(".egg-info")
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            try:
                if fpath.stat().st_size <= MAX_FILE_SIZE_BYTES:
                    collected.append(fpath)
            except OSError:
                continue
    return sorted(collected)


def scan_file(
    file_path: Path,
    base_dir: Path,
    rules: List[Rule],
    min_severity: Severity = Severity.LOW,
) -> List[Finding]:
    """Scan a single file against all applicable rules."""
    filename = file_path.name
    applicable_rules = [
        r for r in rules
        if r.severity.rank >= min_severity.rank and _matches_any_pattern(filename, r.file_patterns)
    ]
    if not applicable_rules:
        return []

    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    try:
        rel_path = str(file_path.relative_to(base_dir))
    except ValueError:
        rel_path = str(file_path)

    findings: List[Finding] = []
    lines = content.splitlines()

    for line_idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, filename):
            continue
        # Allow inline suppression comment: # ratemysql: ignore or -- ratemysql: ignore
        if "ratemysql: ignore" in line.lower() or "ratemysql:ignore" in line.lower():
            continue

        for rule in applicable_rules:
            matched = False
            for regex in rule.regex_patterns:
                if regex.search(line):
                    matched = True
                    break
            if matched:
                snippet = line.strip()
                if len(snippet) > 140:
                    snippet = snippet[:137] + "..."
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        penalty=rule.penalty,
                        file_path=rel_path,
                        line_number=line_idx,
                        line_content=snippet,
                        description=rule.description,
                        recommendation=rule.recommendation,
                        cwe=rule.cwe,
                    )
                )

    return findings


def scan_path(
    target_path: str,
    min_severity: Severity = Severity.LOW,
    categories: Optional[List[Category]] = None,
    ignore_rules: Optional[List[str]] = None,
    extra_ignore_dirs: Optional[List[str]] = None,
) -> ScanReport:
    """Scan a file or directory and compute the full security score report."""
    root = Path(target_path).resolve()
    base_dir = root.parent if root.is_file() else root

    all_rules = get_all_rules()
    if categories:
        cat_set = set(categories)
        all_rules = [r for r in all_rules if r.category in cat_set]
    if ignore_rules:
        ignore_id_set = {r.upper().strip() for r in ignore_rules}
        all_rules = [r for r in all_rules if r.id.upper() not in ignore_id_set]

    files = collect_target_files(target_path, extra_ignore=extra_ignore_dirs)
    all_findings: List[Finding] = []
    scanned_count = 0

    for fpath in files:
        if any(_matches_any_pattern(fpath.name, r.file_patterns) for r in all_rules):
            scanned_count += 1
            file_findings = scan_file(fpath, base_dir, all_rules, min_severity=min_severity)
            all_findings.extend(file_findings)

    # Sort findings by severity (CRITICAL first), then file path and line number
    all_findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line_number))

    rule_map: Dict[str, Rule] = {r.id: r for r in all_rules}
    return calculate_score_report(
        target_path=str(root),
        files_scanned=scanned_count,
        findings=all_findings,
        rule_map=rule_map,
    )
