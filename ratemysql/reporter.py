"""Rich-style terminal reporter, JSON exporter, and Markdown exporter for RateMySQL."""

import json
import sys
from typing import List
import click
from ratemysql.models import Category, Finding, Rule, ScanReport, Severity


def _ensure_utf8_stdout() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass


def _severity_badge(sev: Severity) -> str:
    colors = {
        Severity.CRITICAL: ("bright_red", "CRITICAL"),
        Severity.HIGH: ("red", "HIGH    "),
        Severity.MEDIUM: ("yellow", "MEDIUM  "),
        Severity.LOW: ("cyan", "LOW     "),
    }
    fg, label = colors[sev]
    return click.style(f"[{label}]", fg=fg, bold=True)


def _score_color(score: int) -> str:
    if score >= 85:
        return "bright_green"
    if score >= 70:
        return "green"
    if score >= 50:
        return "yellow"
    if score >= 30:
        return "red"
    return "bright_red"


def _progress_bar(score: int, width: int = 24) -> str:
    filled = int(round((score / 100.0) * width))
    empty = max(0, width - filled)
    color = _score_color(score)
    bar_filled = click.style("█" * filled, fg=color)
    bar_empty = click.style("░" * empty, fg="bright_black")
    return f"{bar_filled}{bar_empty}"


def print_terminal_report(report: ScanReport, show_recommendations: bool = True) -> None:
    """Print a vibrant, structured security scorecard and detailed findings to the terminal."""
    _ensure_utf8_stdout()
    line_sep = click.style("═" * 82, fg="bright_blue")
    thin_sep = click.style("─" * 82, fg="bright_black")

    click.echo()
    click.echo(line_sep)
    title = click.style("  🛡️  RATEMYSQL - BÁO CÁO ĐÁNH GIÁ & CHẤM ĐIỂM BẢO MẬT SQL (STATIC AUDITOR)", fg="bright_cyan", bold=True)
    click.echo(title)
    click.echo(line_sep)

    # Target & Scan stats
    click.echo(f"  📂 Mục tiêu quét : {click.style(report.target_path, fg='white', bold=True)}")
    click.echo(f"  📄 Số file đã quét: {click.style(str(report.files_scanned), fg='bright_white', bold=True)} files")
    click.echo(
        f"  🔍 Tổng số lỗi   : {click.style(str(len(report.findings)), fg='bright_yellow' if report.findings else 'bright_green', bold=True)} phát hiện"
    )
    click.echo(thin_sep)

    # Overall Score Box
    s_color = _score_color(report.overall_score)
    score_str = click.style(f"{report.overall_score}/100", fg=s_color, bold=True)
    grade_str = click.style(f"Hạng {report.grade}", fg=s_color, bold=True)
    risk_str = click.style(report.risk_level, fg=s_color, bold=True)
    bar = _progress_bar(report.overall_score, width=28)

    click.echo(f"  🏆 ĐIỂM BẢO MẬT  : {score_str}  {bar}  [{grade_str} - {risk_str}]")
    click.echo(f"  💬 Đánh giá      : {report.summary_text}")
    click.echo(thin_sep)

    # Severity Breakdown
    crit_c = report.severity_counts[Severity.CRITICAL]
    high_c = report.severity_counts[Severity.HIGH]
    med_c = report.severity_counts[Severity.MEDIUM]
    low_c = report.severity_counts[Severity.LOW]

    click.echo(
        "  📊 Mức độ lỗi    : "
        + click.style(f"CRITICAL: {crit_c}", fg="bright_red", bold=True)
        + "  |  "
        + click.style(f"HIGH: {high_c}", fg="red", bold=True)
        + "  |  "
        + click.style(f"MEDIUM: {med_c}", fg="yellow", bold=True)
        + "  |  "
        + click.style(f"LOW: {low_c}", fg="cyan", bold=True)
    )
    click.echo(thin_sep)

    # Category Score Table
    click.echo(click.style("  📌 ĐIỂM CHI TIẾT THEO NHÓM BẢO MẬT:", fg="bright_white", bold=True))
    for cat in Category:
        cs = report.category_scores[cat]
        c_color = _score_color(cs.score)
        c_bar = _progress_bar(cs.score, width=16)
        cat_name = f"{cat.label:<42}"
        score_col = click.style(f"{cs.score:>3}/100", fg=c_color, bold=True)
        issue_col = (
            click.style(f"({cs.findings_count} lỗi, -{cs.deducted}đ)", fg="yellow")
            if cs.findings_count > 0
            else click.style("(An toàn)", fg="bright_green")
        )
        click.echo(f"     • {cat_name} {c_bar} {score_col} {issue_col}")

    click.echo(line_sep)

    if not report.findings:
        click.echo(
            click.style(
                "\n  ✅ Tuyệt vời! Không phát hiện lỗi cấu hình hay lỗ hổng SQL phổ biến nào.\n",
                fg="bright_green",
                bold=True,
            )
        )
        return

    # Detailed Findings
    click.echo(click.style("\n  🚨 CHI TIẾT CÁC LỖI PHÁT HIỆN & HƯỚNG KHẮC PHỤC:", fg="bright_yellow", bold=True))
    click.echo()

    for idx, finding in enumerate(report.findings, start=1):
        badge = _severity_badge(finding.severity)
        rule_tag = click.style(f"({finding.rule_id} | {finding.cwe})", fg="bright_black")
        penalty_tag = click.style(f"[-{finding.penalty} điểm]", fg="red")
        header = f"  {idx:>2}. {badge} {click.style(finding.title, fg='bright_white', bold=True)} {rule_tag} {penalty_tag}"
        click.echo(header)

        loc = click.style(f"{finding.file_path}:{finding.line_number}", fg="bright_cyan", underline=True)
        click.echo(f"      📍 Vị trí   : {loc}")
        click.echo(f"      💻 Mã nguồn : {click.style(finding.line_content, fg='bright_magenta')}")
        click.echo(f"      ⚠️  Nguyên nhân: {finding.description}")
        if show_recommendations:
            click.echo(
                f"      🛠️  Cách sửa : {click.style(finding.recommendation, fg='bright_green')}"
            )
        click.echo(f"      {click.style('·' * 74, fg='bright_black')}")

    click.echo()


def print_rules_catalog(rules: List[Rule]) -> None:
    """Display all built-in static security rules."""
    _ensure_utf8_stdout()
    line_sep = click.style("═" * 82, fg="bright_blue")
    click.echo()
    click.echo(line_sep)
    click.echo(
        click.style(
            f"  📚 DANH MỤC {len(rules)} QUY TẮC KIỂM TRA BẢO MẬT SQL TĨNH (NO-AI ENGINE)",
            fg="bright_cyan",
            bold=True,
        )
    )
    click.echo(line_sep)

    for rule in rules:
        badge = _severity_badge(rule.severity)
        rid = click.style(rule.id, fg="bright_yellow", bold=True)
        cat = click.style(f"[{rule.category.value}]", fg="bright_blue")
        pen = click.style(f"-{rule.penalty}đ", fg="red")
        click.echo(f"  {rid} {badge} {cat} ({pen}) - {click.style(rule.title, bold=True)}")
        click.echo(f"      • CWE       : {rule.cwe} | File áp dụng: {', '.join(rule.file_patterns[:6])}")
        click.echo(f"      • Khuyến nghị: {click.style(rule.recommendation, fg='green')}")
        click.echo()


def export_json_report(report: ScanReport, output_path: str) -> None:
    """Save the scan report as a formatted JSON file."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)


def export_markdown_report(report: ScanReport, output_path: str) -> None:
    """Save the scan report as a Markdown file."""
    lines = [
        "# 🛡️ RateMySQL - Báo cáo Đánh giá Bảo mật SQL",
        "",
        f"- **Mục tiêu quét**: `{report.target_path}`",
        f"- **Số file đã quét**: `{report.files_scanned}`",
        f"- **Điểm bảo mật**: **{report.overall_score}/100** (Hạng **{report.grade}** - {report.risk_level})",
        f"- **Đánh giá**: {report.summary_text}",
        "",
        "## 📊 Điểm theo Nhóm Bảo mật",
        "",
        "| Nhóm bảo mật | Điểm | Số lỗi | Điểm trừ |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for cat in Category:
        cs = report.category_scores[cat]
        lines.append(f"| {cat.label} | **{cs.score}/100** | {cs.findings_count} | -{cs.deducted} |")

    lines.extend(["", "## 🚨 Chi tiết các lỗi phát hiện", ""])
    if not report.findings:
        lines.append("✅ Không phát hiện lỗi bảo mật SQL nào.")
    else:
        for idx, f in enumerate(report.findings, start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.severity.value}] {f.title} (`{f.rule_id}` - {f.cwe})",
                    f"- **Vị trí**: `{f.file_path}:{f.line_number}` (Trừ `{f.penalty}` điểm)",
                    f"- **Nội dung phát hiện**: `{f.line_content}`",
                    f"- **Mô tả**: {f.description}",
                    f"- **Khuyến nghị khắc phục**: {f.recommendation}",
                    "",
                ]
            )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
