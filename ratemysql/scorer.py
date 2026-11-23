"""Scoring system and grade calculation for RateMySQL."""

from collections import defaultdict
from typing import Dict, List, Tuple
from ratemysql.models import Category, CategoryScore, Finding, Rule, ScanReport, Severity


def determine_grade(score: int, has_critical: bool) -> Tuple[str, str, str]:
    """Return (Letter Grade, Risk Level, Summary Evaluation) based on 0-100 score."""
    if score >= 95 and not has_critical:
        return (
            "A+",
            "RẤT AN TOÀN (EXCELLENT)",
            "Cấu hình SQL và mã nguồn tuân thủ rất tốt các tiêu chuẩn bảo mật. Không phát hiện rủi ro đáng kể.",
        )
    if score >= 85 and not has_critical:
        return (
            "A",
            "AN TOÀN (GOOD)",
            "Bảo mật SQL ở mức tốt, chỉ có một vài cảnh báo nhỏ cần tối ưu thêm.",
        )
    if score >= 70:
        return (
            "B",
            "TRUNG BÌNH KHÁ (MODERATE)",
            "Hệ thống có một số điểm yếu cấu hình hoặc phân quyền cần được khắc phục sớm.",
        )
    if score >= 50:
        return (
            "C",
            "NGUY CƠ CAO (HIGH RISK)",
            "Phát hiện nhiều lỗi bảo mật SQL hoặc cấu hình nguy hiểm. Cần rà soát và vá lỗi trước khi đưa lên Production.",
        )
    if score >= 30:
        return (
            "D",
            "RẤT NGUY HIỂM (CRITICAL RISK)",
            "Hệ thống tồn tại lỗ hổng nghiêm trọng (SQL Injection, mật khẩu yếu hoặc sai lệch quyền hạn lớn).",
        )
    return (
        "F",
        "BÁO ĐỘNG ĐỎ (SEVERE / COMPROMETED)",
        "Cấu hình và mã nguồn SQL cực kỳ mất an toàn! Có thể bị khai thác chiếm quyền hoặc đánh cắp toàn bộ dữ liệu dễ dàng.",
    )


def calculate_score_report(
    target_path: str,
    files_scanned: int,
    findings: List[Finding],
    rule_map: Dict[str, Rule],
) -> ScanReport:
    """
    Calculate overall security score (0-100) and per-category scores (0-100).
    Uses diminishing returns for repeated occurrences of the exact same rule
    so a single repeated pattern doesn't unfairly mask other categories, while
    still penalizing widespread vulnerabilities.
    """
    category_scores: Dict[Category, CategoryScore] = {
        cat: CategoryScore(category=cat, score=100, deducted=0, findings_count=0)
        for cat in Category
    }
    severity_counts: Dict[Severity, int] = {sev: 0 for sev in Severity}

    rule_occurrence_counts: Dict[str, int] = defaultdict(int)
    total_deduction = 0

    for finding in findings:
        severity_counts[finding.severity] += 1
        cat_score = category_scores[finding.category]
        cat_score.findings_count += 1

        rule_occurrence_counts[finding.rule_id] += 1
        occurrence = rule_occurrence_counts[finding.rule_id]

        rule = rule_map.get(finding.rule_id)
        max_occ = rule.max_occurrences_penalty if rule else 3

        # First occurrence gets 100% penalty, subsequent up to max_occ get 50% penalty
        if occurrence == 1:
            effective_penalty = finding.penalty
        elif occurrence <= max_occ:
            effective_penalty = max(2, finding.penalty // 2)
        else:
            effective_penalty = 1  # Minimal additional penalty after cap

        total_deduction += effective_penalty
        cat_score.deducted += effective_penalty
        cat_score.score = max(0, 100 - cat_score.deducted)

    overall_score = max(0, 100 - total_deduction)
    has_critical = severity_counts[Severity.CRITICAL] > 0

    # Cap grade if there is at least one CRITICAL vulnerability
    grade, risk_level, summary_text = determine_grade(overall_score, has_critical)

    return ScanReport(
        target_path=target_path,
        files_scanned=files_scanned,
        overall_score=overall_score,
        grade=grade,
        risk_level=risk_level,
        summary_text=summary_text,
        findings=findings,
        category_scores=category_scores,
        severity_counts=severity_counts,
    )
