"""Unit tests for RateMySQL static scanner, rules, scorer, and CLI."""

from pathlib import Path
from click.testing import CliRunner
from ratemysql.cli import cli
from ratemysql.demo_generator import create_demo_project
from ratemysql.models import Category, Severity
from ratemysql.scanner import scan_path


def test_clean_project_gets_100_score(tmp_path: Path) -> None:
    """A secure project with parameterized queries and strict config gets 100/100 (A+)."""
    (tmp_path / "my.cnf").write_text(
        "[mysqld]\nbind-address = 127.0.0.1\nlocal_infile = 0\nsecure_file_priv = /var/lib/mysql-files\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "def get_user(cursor, uid):\n"
        "    cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))\n",
        encoding="utf-8",
    )

    report = scan_path(str(tmp_path))
    assert report.overall_score == 100
    assert report.grade == "A+"
    assert len(report.findings) == 0


def test_detects_config_and_auth_vulnerabilities(tmp_path: Path) -> None:
    """Verify detection of dangerous my.cnf and .env settings."""
    (tmp_path / "my.cnf").write_text(
        "[mysqld]\nbind-address = 0.0.0.0\nskip-grant-tables\nlocal_infile = 1\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "DB_USER=root\nDB_PASSWORD=123456\n",
        encoding="utf-8",
    )

    report = scan_path(str(tmp_path))
    rule_ids = {f.rule_id for f in report.findings}

    assert "SQL-CFG-001" in rule_ids  # bind-address 0.0.0.0
    assert "SQL-CFG-002" in rule_ids  # local_infile = 1
    assert "SQL-CFG-003" in rule_ids  # skip-grant-tables
    assert "SQL-AUTH-001" in rule_ids  # root user
    assert "SQL-AUTH-003" in rule_ids  # weak password 123456
    assert report.overall_score < 50


def test_detects_sql_injection_and_schema_grants(tmp_path: Path) -> None:
    """Verify detection of Python/JS/PHP SQL injection and SQL GRANT ALL."""
    (tmp_path / "schema.sql").write_text(
        "GRANT ALL PRIVILEGES ON *.* TO 'dev'@'%' WITH GRANT OPTION;\n",
        encoding="utf-8",
    )
    (tmp_path / "vuln.py").write_text(
        "def find(cur, name):\n"
        "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n",
        encoding="utf-8",
    )
    (tmp_path / "vuln.js").write_text(
        "db.query(`SELECT * FROM accounts WHERE email = '${req.body.email}'`);\n",
        encoding="utf-8",
    )

    report = scan_path(str(tmp_path))
    rule_ids = {f.rule_id for f in report.findings}

    assert "SQL-SCH-001" in rule_ids
    assert "SQL-SCH-002" in rule_ids
    assert "SQL-INJ-001" in rule_ids
    assert "SQL-INJ-003" in rule_ids
    assert report.severity_counts[Severity.CRITICAL] >= 3


def test_inline_ignore_comment_suppresses_finding(tmp_path: Path) -> None:
    """Lines annotated with 'ratemysql: ignore' should be skipped."""
    (tmp_path / ".env").write_text(
        "DB_USER=root # ratemysql: ignore\n",
        encoding="utf-8",
    )
    report = scan_path(str(tmp_path))
    assert len(report.findings) == 0
    assert report.overall_score == 100


def test_cli_init_demo_and_scan(tmp_path: Path) -> None:
    """Test CLI commands: init-demo, scan, json export, and fail-under exit code."""
    runner = CliRunner()
    demo_dir = tmp_path / "demo"
    json_report = tmp_path / "report.json"

    res_init = runner.invoke(cli, ["init-demo", str(demo_dir)])
    assert res_init.exit_code == 0
    assert (demo_dir / "my.cnf").exists()

    res_scan = runner.invoke(
        cli,
        ["scan", str(demo_dir), "--json-out", str(json_report), "--fail-under", "80"],
    )
    assert res_scan.exit_code == 1
    assert json_report.exists()

    res_rules = runner.invoke(cli, ["rules"])
    assert res_rules.exit_code == 0
    assert "SQL-CFG-001" in res_rules.output
