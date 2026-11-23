"""Click CLI interface for RateMySQL."""

import sys
from typing import Optional, Tuple
import click
from ratemysql import __version__
from ratemysql.demo_generator import create_demo_project
from ratemysql.models import Category, Severity
from ratemysql.reporter import (
    export_json_report,
    export_markdown_report,
    print_rules_catalog,
    print_terminal_report,
)
from ratemysql.rules import get_all_rules
from ratemysql.scanner import scan_path


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version=__version__, prog_name="RateMySQL")
def cli() -> None:
    """
    RateMySQL - Công cụ CLI kiểm tra cấu hình SQL, phát hiện lỗi SQL Injection
    và chấm điểm bảo mật SQL dựa trên bộ quy tắc tĩnh (Không dùng AI).
    """
    pass


@cli.command("scan")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option(
    "--severity",
    "-s",
    type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"], case_sensitive=False),
    default="LOW",
    show_default=True,
    help="Mức độ nghiêm trọng tối thiểu để báo cáo.",
)
@click.option(
    "--category",
    "-c",
    multiple=True,
    type=click.Choice([c.value for c in Category], case_sensitive=False),
    help="Chỉ quét các nhóm lỗi cụ thể (có thể truyền nhiều lần).",
)
@click.option(
    "--ignore-rule",
    "-i",
    multiple=True,
    help="Bỏ qua mã quy tắc cụ thể, ví dụ: --ignore-rule SQL-CFG-005.",
)
@click.option(
    "--fail-under",
    type=click.IntRange(0, 100),
    default=None,
    help="Trả về mã thoát lỗi (exit code 1) nếu điểm bảo mật thấp hơn ngưỡng này (dùng cho CI/CD).",
)
@click.option(
    "--json-out",
    type=click.Path(),
    default=None,
    help="Xuất báo cáo chi tiết ra file JSON.",
)
@click.option(
    "--md-out",
    type=click.Path(),
    default=None,
    help="Xuất báo cáo chi tiết ra file Markdown (.md).",
)
@click.option(
    "--no-recommendations",
    is_flag=True,
    default=False,
    help="Ẩn dòng gợi ý sửa lỗi trên Terminal để báo cáo gọn hơn.",
)
def scan_command(
    path: str,
    severity: str,
    category: Tuple[str, ...],
    ignore_rule: Tuple[str, ...],
    fail_under: Optional[int],
    json_out: Optional[str],
    md_out: Optional[str],
    no_recommendations: bool,
) -> None:
    """Quét thư mục hoặc file dự án để chấm điểm bảo mật SQL và báo cáo lỗi."""
    min_sev = Severity(severity.upper())
    selected_categories = [Category(c.upper()) for c in category] if category else None
    ignored_rules = list(ignore_rule) if ignore_rule else None

    report = scan_path(
        target_path=path,
        min_severity=min_sev,
        categories=selected_categories,
        ignore_rules=ignored_rules,
    )

    print_terminal_report(report, show_recommendations=not no_recommendations)

    if json_out:
        export_json_report(report, json_out)
        click.echo(click.style(f"  💾 Đã xuất báo cáo JSON tại: {json_out}", fg="bright_green"))

    if md_out:
        export_markdown_report(report, md_out)
        click.echo(click.style(f"  📝 Đã xuất báo cáo Markdown tại: {md_out}", fg="bright_green"))

    if fail_under is not None and report.overall_score < fail_under:
        click.echo(
            click.style(
                f"\n  ❌ CI/CD Check Failed: Điểm hiện tại ({report.overall_score}/100) thấp hơn ngưỡng yêu cầu ({fail_under}/100).",
                fg="bright_red",
                bold=True,
            )
        )
        sys.exit(1)


@cli.command("rules")
def rules_command() -> None:
    """Hiển thị toàn bộ danh sách các quy tắc kiểm tra bảo mật SQL hiện có."""
    all_rules = get_all_rules()
    print_rules_catalog(all_rules)


@cli.command("init-demo")
@click.argument("target_dir", default="./demo_vulnerable_project")
def init_demo_command(target_dir: str) -> None:
    """Tạo một thư mục dự án mẫu chứa sẵn các lỗi cấu hình SQL & SQLi để chạy thử."""
    created_path = create_demo_project(target_dir)
    click.echo(
        click.style(
            f"\n  ✅ Đã tạo dự án mẫu chứa lỗi bảo mật SQL tại: {created_path}",
            fg="bright_green",
            bold=True,
        )
    )
    click.echo(
        f"  👉 Chạy lệnh sau để kiểm tra thử:\n     {click.style(f'python -m ratemysql scan {target_dir}', fg='bright_cyan', bold=True)}\n"
    )


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
