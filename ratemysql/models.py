"""Data models for RateMySQL rules, findings, and score reports."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, List, Optional, Pattern


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def default_penalty(self) -> int:
        penalties = {
            Severity.CRITICAL: 20,
            Severity.HIGH: 12,
            Severity.MEDIUM: 6,
            Severity.LOW: 2,
        }
        return penalties[self]

    @property
    def rank(self) -> int:
        ranks = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }
        return ranks[self]


class Category(str, Enum):
    CONFIG = "DB_CONFIG"
    AUTH = "CREDENTIALS_AUTH"
    SCHEMA = "SQL_SCHEMA_GRANTS"
    INJECTION = "SQL_INJECTION"

    @property
    def label(self) -> str:
        labels = {
            Category.CONFIG: "Cấu hình Database & Kết nối (DB Config)",
            Category.AUTH: "Xác thực & Mật khẩu (Credentials & Auth)",
            Category.SCHEMA: "Phân quyền & Schema SQL (Grants & Schema)",
            Category.INJECTION: "Lỗ hổng SQL Injection trong Code (SQLi)",
        }
        return labels[self]


@dataclass
class Rule:
    id: str
    title: str
    category: Category
    severity: Severity
    penalty: int
    description: str
    recommendation: str
    cwe: str
    file_patterns: List[str]
    regex_patterns: List[Pattern] = field(default_factory=list)
    custom_checker: Optional[Callable[[str, str], List["Finding"]]] = None
    max_occurrences_penalty: int = 3  # Cap how many times same rule deducts points


@dataclass
class Finding:
    rule_id: str
    title: str
    category: Category
    severity: Severity
    penalty: int
    file_path: str
    line_number: int
    line_content: str
    description: str
    recommendation: str
    cwe: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category.value,
            "category_label": self.category.label,
            "severity": self.severity.value,
            "penalty": self.penalty,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "line_content": self.line_content,
            "description": self.description,
            "recommendation": self.recommendation,
            "cwe": self.cwe,
        }


@dataclass
class CategoryScore:
    category: Category
    score: int = 100
    deducted: int = 0
    findings_count: int = 0


@dataclass
class ScanReport:
    target_path: str
    files_scanned: int
    overall_score: int
    grade: str
    risk_level: str
    summary_text: str
    findings: List[Finding]
    category_scores: Dict[Category, CategoryScore]
    severity_counts: Dict[Severity, int]

    def to_dict(self) -> dict:
        return {
            "target_path": self.target_path,
            "files_scanned": self.files_scanned,
            "overall_score": self.overall_score,
            "grade": self.grade,
            "risk_level": self.risk_level,
            "summary_text": self.summary_text,
            "severity_counts": {k.value: v for k, v in self.severity_counts.items()},
            "category_scores": {
                k.value: {
                    "label": k.label,
                    "score": v.score,
                    "deducted": v.deducted,
                    "findings_count": v.findings_count,
                }
                for k, v in self.category_scores.items()
            },
            "findings": [f.to_dict() for f in self.findings],
        }
