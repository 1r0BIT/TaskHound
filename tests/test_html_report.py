"""
Tests for taskhound/output/html_report.py

Tests the HTML audit report generation including:
- Severity calculation for various task configurations
- Statistics aggregation
- HTML generation
- Report file writing
"""

import os
import tempfile
import time

import pytest

from taskhound.models.task import TaskRow
from taskhound.output.html_report import (
    AuditStatistics,
    SeverityScore,
    _generate_attack_path_summary,
    _generate_classification_reference,
    _generate_finding_detail,
    calculate_severity,
    calculate_statistics,
    generate_audit_summary,
    generate_html_report,
)

# ============================================================================
# Test Data Fixtures
# ============================================================================

@pytest.fixture
def tier0_task_stored_creds():
    """A TIER-0 task with stored credentials."""
    return {
        "host": "DC01.DOMAIN.COM",
        "path": "\\AdminBackup",
        "type": "TIER-0",
        "runas": "DOMAIN\\Administrator",
        "credentials_hint": "stored_credentials",
        "enabled": "true",
        "cred_password_valid": True,
    }


@pytest.fixture
def priv_task_stored_creds():
    """A PRIV task with stored credentials."""
    return {
        "host": "SRV01.DOMAIN.COM",
        "path": "\\ServiceTask",
        "type": "PRIV",
        "runas": "DOMAIN\\ServiceAccount",
        "credentials_hint": "stored_credentials",
        "enabled": "true",
    }


@pytest.fixture
def normal_task_no_creds():
    """A normal task without stored credentials."""
    return {
        "host": "WS01.DOMAIN.COM",
        "path": "\\UserTask",
        "type": "TASK",
        "runas": "DOMAIN\\User1",
        "credentials_hint": "no_saved_credentials",
        "enabled": "true",
    }


@pytest.fixture
def decrypted_task():
    """A task with decrypted password."""
    return {
        "host": "SRV02.DOMAIN.COM",
        "path": "\\CompromisedTask",
        "type": "TIER-0",
        "runas": "DOMAIN\\DomainAdmin",
        "credentials_hint": "stored_credentials",
        "enabled": "true",
        "decrypted_password": "SuperSecret123!",
    }


@pytest.fixture
def failure_task():
    """A FAILURE type task (should be excluded from stats)."""
    return {
        "host": "OFFLINE.DOMAIN.COM",
        "path": "",
        "type": "FAILURE",
        "reason": "Connection failed",
    }


@pytest.fixture
def sample_rows(tier0_task_stored_creds, priv_task_stored_creds, normal_task_no_creds, decrypted_task, failure_task):
    """Collection of sample tasks for testing."""
    return [
        tier0_task_stored_creds,
        priv_task_stored_creds,
        normal_task_no_creds,
        decrypted_task,
        failure_task,
    ]


# ============================================================================
# Severity Calculation Tests
# ============================================================================

class TestSeverityCalculation:
    """Tests for the calculate_severity function with categorical rules."""

    def test_tier0_stored_creds_valid_is_critical(self, tier0_task_stored_creds):
        """TIER-0 + stored creds + valid password = CRITICAL."""
        severity = calculate_severity(tier0_task_stored_creds)

        assert severity.level == "CRITICAL"
        assert "Tier-0 privileged account" in severity.factors
        assert "Credentials stored (DPAPI)" in severity.factors
        assert "Password confirmed valid" in severity.factors

    def test_tier0_stored_creds_unconfirmed_is_high(self):
        """TIER-0 + stored creds + unconfirmed = HIGH."""
        task = {
            "type": "TIER-0",
            "runas": "DOMAIN\\Administrator",
            "credentials_hint": "stored_credentials",
        }
        severity = calculate_severity(task)

        assert severity.level == "HIGH"
        assert "Tier-0 privileged account" in severity.factors

    def test_tier0_stored_creds_credential_guard_is_high(self):
        """TIER-0 + stored creds + Credential Guard = HIGH, even when RPC validated it."""
        task = {
            "type": "TIER-0",
            "runas": "DOMAIN\\Administrator",
            "credentials_hint": "stored_credentials",
            "cred_password_valid": True,
            "credential_guard": True,
        }
        severity = calculate_severity(task)

        assert severity.level == "HIGH"
        assert any("Credential Guard enabled" in f for f in severity.factors)
        assert any("hijackable" in f for f in severity.factors)

    def test_priv_stored_creds_credential_guard_is_medium(self):
        """PRIV + stored creds + Credential Guard = MEDIUM, even when RPC validated it."""
        task = {
            "type": "PRIV",
            "runas": "DOMAIN\\ServiceAccount",
            "credentials_hint": "stored_credentials",
            "cred_password_valid": True,
            "credential_guard": True,
        }
        severity = calculate_severity(task)

        assert severity.level == "MEDIUM"
        assert any("Credential Guard enabled" in f for f in severity.factors)

    def test_credential_guard_matrix_and_detail_mention_task_hijack(self):
        """HTML reference, attack summary, and finding detail explain residual task risk."""
        reference = _generate_classification_reference()
        assert "Credential Guard-protected" in reference
        assert "hijackable" in reference

        row = {
            "host": "SRV25.DOMAIN.COM",
            "path": "\\AdminTask",
            "type": "TIER-0",
            "runas": "DOMAIN\\Administrator",
            "credentials_hint": "stored_credentials",
            "credential_guard": True,
        }
        summary = _generate_attack_path_summary(
            AuditStatistics(), [(SeverityScore(level="HIGH", factors=[]), row, "task")]
        )
        assert "Credential Guard was detected on 1 host" in summary
        assert "hijacked" in summary

        detail = _generate_finding_detail(row, "task", "finding-1")
        assert "Credential Guard" in detail
        assert "task remains hijackable" in detail

    def test_tier0_no_stored_creds_is_medium(self):
        """TIER-0 without stored creds = MEDIUM."""
        task = {
            "type": "TIER-0",
            "runas": "DOMAIN\\Administrator",
            "credentials_hint": "no_saved_credentials",
        }
        severity = calculate_severity(task)

        assert severity.level == "MEDIUM"

    def test_priv_stored_creds_valid_is_high(self):
        """PRIV + stored creds + valid password = HIGH."""
        task = {
            "type": "PRIV",
            "runas": "DOMAIN\\ServiceAccount",
            "credentials_hint": "stored_credentials",
            "cred_password_valid": True,
        }
        severity = calculate_severity(task)

        assert severity.level == "HIGH"
        assert "Privileged account" in severity.factors

    def test_priv_stored_creds_unconfirmed_is_medium(self, priv_task_stored_creds):
        """PRIV + stored creds + unconfirmed = MEDIUM."""
        severity = calculate_severity(priv_task_stored_creds)

        assert severity.level == "MEDIUM"
        assert "Privileged account" in severity.factors

    def test_priv_no_stored_creds_is_low(self):
        """PRIV without stored creds = LOW."""
        task = {
            "type": "PRIV",
            "runas": "DOMAIN\\ServiceAccount",
            "credentials_hint": "no_saved_credentials",
        }
        severity = calculate_severity(task)

        assert severity.level == "LOW"

    def test_task_stored_creds_is_low(self):
        """Standard TASK + stored creds = LOW."""
        task = {
            "type": "TASK",
            "runas": "DOMAIN\\User1",
            "credentials_hint": "stored_credentials",
        }
        severity = calculate_severity(task)

        assert severity.level == "LOW"

    def test_task_no_stored_creds_is_info(self, normal_task_no_creds):
        """Standard TASK without stored creds = INFO."""
        severity = calculate_severity(normal_task_no_creds)

        assert severity.level == "INFO"

    def test_failure_is_info(self, failure_task):
        """Connection failures = INFO."""
        severity = calculate_severity(failure_task)

        assert severity.level == "INFO"
        assert "Connection failed" in severity.factors

    def test_outdated_password_factor(self):
        """Tasks with invalid/outdated passwords should note it in factors."""
        task = {
            "type": "PRIV",
            "credentials_hint": "stored_credentials",
            "cred_status": "invalid",
        }
        severity = calculate_severity(task)

        assert "Password outdated/invalid" in severity.factors

    def test_account_disabled_factor(self):
        """Tasks with disabled accounts should note it in factors."""
        task = {
            "type": "TIER-0",
            "credentials_hint": "stored_credentials",
            "cred_password_valid": True,  # Needed for CRITICAL
            "reason": "[ACCOUNT DISABLED] Member of Domain Admins",
        }
        severity = calculate_severity(task)

        assert "Account currently disabled in AD" in severity.factors
        # Severity should remain the same (still CRITICAL with stored creds + valid password)
        assert severity.level == "CRITICAL"

    def test_account_enabled_no_factor(self):
        """Tasks without disabled indicator should not have the factor."""
        task = {
            "type": "TIER-0",
            "credentials_hint": "stored_credentials",
            "reason": "Member of Domain Admins",
        }
        severity = calculate_severity(task)

        assert "Account currently disabled in AD" not in severity.factors


class TestSeverityScore:
    """Tests for the SeverityScore dataclass."""

    def test_css_class_generation(self):
        """CSS class should be lowercase severity level."""
        severity = SeverityScore(level="CRITICAL", factors=[])
        assert severity.css_class == "severity-critical"

        severity = SeverityScore(level="HIGH", factors=[])
        assert severity.css_class == "severity-high"


# ============================================================================
# Statistics Calculation Tests
# ============================================================================

class TestStatisticsCalculation:
    """Tests for the calculate_statistics function."""

    def test_basic_stats_calculation(self, sample_rows):
        """Should correctly count tasks and hosts."""
        stats = calculate_statistics(sample_rows)

        # FAILURE rows should be excluded from task count
        assert stats.total_tasks == 4  # 5 rows - 1 failure
        assert stats.total_hosts == 4  # Unique hosts (excluding failure)

    def test_tier0_counting(self, sample_rows):
        """Should correctly count TIER-0 tasks."""
        stats = calculate_statistics(sample_rows)

        # 2 TIER-0 tasks: tier0_task_stored_creds and decrypted_task
        assert stats.tier0_count == 2

    def test_decrypted_counting(self, sample_rows):
        """Should correctly count tasks with decrypted passwords."""
        stats = calculate_statistics(sample_rows)

        assert stats.decrypted_count == 1

    def test_tier0_accounts_list(self, sample_rows):
        """Should track TIER-0 account names."""
        stats = calculate_statistics(sample_rows)

        assert len(stats.tier0_accounts) == 2
        assert "DOMAIN\\Administrator" in stats.tier0_accounts
        assert "DOMAIN\\DomainAdmin" in stats.tier0_accounts

    def test_overall_risk_calculation(self):
        """Should calculate overall risk based on findings."""
        # Critical findings -> CRITICAL risk
        critical_stats = AuditStatistics(
            total_hosts=1, total_tasks=1,
            critical_count=1, high_count=0, medium_count=0, low_count=0, info_count=0,
            tier0_count=0, decrypted_count=0, tier0_accounts=[],
        )
        assert critical_stats.overall_risk == "CRITICAL"

        # Decrypted passwords -> CRITICAL risk
        decrypt_stats = AuditStatistics(
            total_hosts=1, total_tasks=1,
            critical_count=0, high_count=0, medium_count=0, low_count=0, info_count=1,
            tier0_count=0, decrypted_count=1, tier0_accounts=[],
        )
        assert decrypt_stats.overall_risk == "CRITICAL"

        # High findings or TIER-0 -> HIGH risk
        high_stats = AuditStatistics(
            total_hosts=1, total_tasks=1,
            critical_count=0, high_count=1, medium_count=0, low_count=0, info_count=0,
            tier0_count=0, decrypted_count=0, tier0_accounts=[],
        )
        assert high_stats.overall_risk == "HIGH"

        # No significant findings -> INFO
        clean_stats = AuditStatistics(
            total_hosts=1, total_tasks=1,
            critical_count=0, high_count=0, medium_count=0, low_count=0, info_count=1,
            tier0_count=0, decrypted_count=0, tier0_accounts=[],
        )
        assert clean_stats.overall_risk == "INFO"

    def test_empty_rows_handling(self):
        """Should handle empty input gracefully."""
        stats = calculate_statistics([])

        assert stats.total_hosts == 0
        assert stats.total_tasks == 0
        assert stats.overall_risk == "INFO"

    def test_tier0_accounts_deduplication_case_insensitive(self):
        """Should deduplicate tier0 accounts with different cases."""
        rows = [
            {
                "host": "host1",
                "type": "TIER-0",
                "runas": "DOMAIN\\Administrator",
                "credentials_hint": "stored",
            },
            {
                "host": "host2",
                "type": "TIER-0",
                "runas": "domain\\administrator",
                "credentials_hint": "stored",
            },
            {
                "host": "host3",
                "type": "TIER-0",
                "runas": "Administrator",
                "credentials_hint": "stored",
            },
        ]
        stats = calculate_statistics(rows)

        # Should deduplicate to 1 account (preferring the one with domain)
        assert len(stats.tier0_accounts) == 1
        # Should prefer the version with domain prefix
        assert stats.tier0_accounts[0].lower() in ["domain\\administrator"]

    def test_tier0_accounts_deduplication_domain_variations(self):
        """Should deduplicate accounts with and without domain prefix."""
        rows = [
            {
                "host": "host1",
                "type": "TIER-0",
                "runas": "highpriv",
                "credentials_hint": "stored",
            },
            {
                "host": "host2",
                "type": "TIER-0",
                "runas": "BADSUCCESSOR\\highpriv",
                "credentials_hint": "stored",
            },
            {
                "host": "host3",
                "type": "TIER-0",
                "runas": "badsuccessor\\highpriv",
                "credentials_hint": "stored",
            },
        ]
        stats = calculate_statistics(rows)

        # Should deduplicate to 1 account
        assert len(stats.tier0_accounts) == 1
        # Should prefer the version with domain prefix
        assert "\\" in stats.tier0_accounts[0]

# ============================================================================
# HTML Generation Tests
# ============================================================================

class TestHtmlReportGeneration:
    """Tests for HTML report generation."""

    def test_generate_report_creates_file(self, sample_rows):
        """Should create an HTML file at the specified path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            result = generate_html_report(sample_rows, output_path)

            assert result == output_path
            assert os.path.exists(output_path)

    def test_generate_report_content(self, sample_rows):
        """Generated HTML should contain key sections."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            generate_html_report(sample_rows, output_path)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # Check for key sections
            assert "TaskHound Security Audit Report" in content
            assert "Summary" in content
            assert "Detailed Findings" in content

            # Check for task data
            assert "DC01.DOMAIN.COM" in content
            assert "DOMAIN\\Administrator" in content

    def test_generate_report_creates_directory(self, sample_rows):
        """Should create output directory if it doesn't exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "subdir", "nested", "report.html")

            generate_html_report(sample_rows, output_path)

            assert os.path.exists(output_path)

    def test_generate_report_with_custom_timestamp(self, sample_rows):
        """Should use custom timestamp if provided."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")
            custom_time = "2025-11-29 12:00:00"

            generate_html_report(sample_rows, output_path, scan_time=custom_time)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            assert custom_time in content

    def test_generate_report_empty_rows(self):
        """Should handle empty input gracefully."""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            generate_html_report([], output_path)

            assert os.path.exists(output_path)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            assert "No findings to display" in content


class TestAuditSummary:
    """Tests for the generate_audit_summary function."""

    def test_returns_stats_and_findings(self, sample_rows):
        """Should return statistics and sorted findings."""
        stats, findings = generate_audit_summary(sample_rows)

        assert isinstance(stats, AuditStatistics)
        assert isinstance(findings, list)
        assert len(findings) == 4  # Excludes FAILURE row

    def test_findings_sorted_by_severity(self, sample_rows):
        """Findings should be sorted by severity level descending."""
        _, findings = generate_audit_summary(sample_rows)

        order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        ranks = [order[f[0].level] for f in findings]
        assert ranks == sorted(ranks, reverse=True)
        assert [f[0].level for f in findings] == ["CRITICAL", "HIGH", "MEDIUM", "INFO"]

    def test_findings_include_severity_and_row(self, sample_rows):
        """Each finding should be a tuple of (SeverityScore, row_dict, kind)."""
        _, findings = generate_audit_summary(sample_rows)

        for severity, row, kind in findings:
            assert isinstance(severity, SeverityScore)
            assert isinstance(row, dict)
            assert kind in ("task", "service")


# ============================================================================
# Edge Cases and Integration Tests
# ============================================================================

class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_task_with_only_resolved_runas(self):
        """Should handle tasks with only resolved_runas (no runas)."""
        task = {
            "host": "SRV01.DOMAIN.COM",
            "path": "\\TestTask",
            "type": "PRIV",
            "resolved_runas": "DOMAIN\\ResolvedUser",
            "credentials_hint": "stored_credentials",
        }

        stats = calculate_statistics([task])
        assert stats.total_tasks == 1

    def test_task_with_sid_runas(self):
        """Should handle tasks with SID as runas."""
        task = {
            "host": "SRV01.DOMAIN.COM",
            "path": "\\TestTask",
            "type": "TASK",
            "runas": "S-1-5-21-123456789-987654321-111111111-1001",
            "credentials_hint": "stored_credentials",
        }

        stats = calculate_statistics([task])
        # SID-based runas should still be counted as a task finding
        assert stats.total_tasks == 1
        assert stats.low_count == 1

    def test_mixed_taskrow_and_dict(self):
        """Should handle mix of TaskRow objects and dicts."""
        from taskhound.models.task import TaskRow

        task_row = TaskRow(
            host="SRV01.DOMAIN.COM",
            path="\\TestTask",
            type="PRIV",
            runas="DOMAIN\\User1",
            credentials_hint="stored_credentials",
        )
        task_dict = {
            "host": "SRV02.DOMAIN.COM",
            "path": "\\TestTask2",
            "type": "TASK",
            "runas": "DOMAIN\\User2",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            # Should not raise
            generate_html_report([task_row, task_dict], output_path)

            assert os.path.exists(output_path)

    def test_very_long_task_path(self):
        """Should handle very long task paths without breaking layout."""
        task = {
            "host": "SRV01.DOMAIN.COM",
            "path": "\\Very\\Long\\Path\\That\\Goes\\On\\And\\On\\And\\Never\\Seems\\To\\End\\TaskName",
            "type": "TASK",
            "runas": "DOMAIN\\User",
            "credentials_hint": "stored_credentials",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            generate_html_report([task], output_path)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            assert "Never\\Seems\\To\\End" in content

    def test_special_characters_in_password(self):
        """Should properly escape special characters in decrypted passwords."""
        task = {
            "host": "SRV01.DOMAIN.COM",
            "path": "\\TestTask",
            "type": "TIER-0",
            "runas": "DOMAIN\\Admin",
            "credentials_hint": "stored_credentials",
            "decrypted_password": "P@ss<word>&\"'123!",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            generate_html_report([task], output_path)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # Password should be escaped but present
            assert "P@ss&lt;word&gt;" in content

    def test_none_values_in_task_fields(self):
        """Should handle None values in task fields without crashing."""
        task = {
            "host": "SRV01.DOMAIN.COM",
            "path": None,  # None path
            "type": None,  # None type
            "runas": None,  # None runas
            "resolved_runas": None,  # None resolved_runas too
            "credentials_hint": "stored_credentials",
            "decrypted_password": None,  # None password
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")

            # Should not raise AttributeError
            generate_html_report([task], output_path)

            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # Should have fallback values
            assert "N/A" in content or "Unknown" in content


class TestSkippedRows:
    """SKIPPED (dual-homed duplicate) rows are not findings."""

    def test_skipped_rows_excluded_from_statistics_and_findings(self):
        skipped = TaskRow.skipped("DUP.DOMAIN.COM", "Duplicate of DC01", target_ip="10.0.0.2")
        normal = {
            "host": "WS01.DOMAIN.COM",
            "path": "\\UserTask",
            "type": "TASK",
            "runas": "DOMAIN\\User1",
            "credentials_hint": "no_saved_credentials",
        }

        stats = calculate_statistics([skipped, normal])
        assert stats.total_tasks == 1
        assert stats.total_hosts == 1

        _, findings = generate_audit_summary([skipped, normal])
        assert len(findings) == 1
        assert findings[0][1]["host"] == "WS01.DOMAIN.COM"

        only_skipped = calculate_statistics([skipped])
        assert only_skipped.total_tasks == 0
        assert only_skipped.total_hosts == 0
        _, empty_findings = generate_audit_summary([skipped])
        assert empty_findings == []

    def test_skipped_rows_excluded_from_html_report(self):
        skipped = TaskRow.skipped("DUP.DOMAIN.COM", "Duplicate of DC01", target_ip="10.0.0.2")
        normal = {
            "host": "WS01.DOMAIN.COM",
            "path": "\\UserTask",
            "type": "TASK",
            "runas": "DOMAIN\\User1",
            "credentials_hint": "no_saved_credentials",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "report.html")
            generate_html_report([skipped, normal], output_path)
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

        assert "DUP.DOMAIN.COM" not in content
        assert "Duplicate of DC01" not in content
        assert "WS01.DOMAIN.COM" in content


class TestFindingDetail:
    """Detail panel reads real TaskRow fields and credential states."""

    def test_detail_renders_trigger_command_last_run_and_return_code(self):
        row = TaskRow(
            host="DC01.DOMAIN.COM",
            path="\\Windows\\System32\\Tasks\\AdminBackup",
            type="TIER-0",
            runas="DOMAIN\\Administrator",
            command="powershell.exe",
            arguments="-File C:\\scripts\\backup.ps1",
            trigger_type="Calendar",
            start_boundary="2024-01-01T08:00:00",
            interval="PT30M",
            days_interval="1",
            cred_status="valid",
            cred_password_valid=True,
            cred_hijackable=True,
            cred_last_run="2024-01-02T03:04:05",
            cred_return_code="0x0",
        )

        detail = _generate_finding_detail(row, "task", "finding-real")

        assert "Trigger" in detail
        assert "Calendar" in detail
        assert "2024-01-01 08:00" in detail
        assert "30min" in detail
        assert "daily" in detail
        assert "powershell.exe -File C:\\scripts\\backup.ps1" in detail
        assert "Last Run" in detail
        assert "2024-01-02T03:04:05" in detail
        assert "Return Code" in detail
        assert "0x0 (STATUS_SUCCESS)" in detail
        assert "VALID" in detail

    def test_detail_renders_unparseable_return_code_verbatim(self):
        row = {
            "host": "DC01.DOMAIN.COM",
            "path": "\\Task",
            "type": "TASK",
            "cred_return_code": "not-a-code",
        }

        detail = _generate_finding_detail(row, "task", "finding-bad-code")

        assert "Return Code" in detail
        assert "not-a-code" in detail

    def test_credential_states_render_distinctly(self):
        def detail_for(extra):
            row = {
                "host": "DC01.DOMAIN.COM",
                "path": "\\Task",
                "type": "TIER-0",
                "runas": "DOMAIN\\Admin",
                "credentials_hint": "stored_credentials",
                **extra,
            }
            return _generate_finding_detail(row, "task", "finding-cred")

        unknown = detail_for({"cred_status": "unknown", "cred_password_valid": False})
        unknown_with_analysis = detail_for({
            "cred_status": "unknown",
            "cred_password_valid": False,
            "password_analysis": "BAD: Password older than pwdLastSet",
        })
        blocked = detail_for({"cred_status": "blocked", "cred_password_valid": False})
        invalid = detail_for({"cred_status": "invalid", "cred_password_valid": False})
        stale = detail_for({"cred_status": "stale", "cred_password_valid": False})

        assert "UNKNOWN" in unknown
        assert "Invalid" not in unknown
        assert "UNKNOWN" in unknown_with_analysis
        assert "INVALID" not in unknown_with_analysis
        assert "Invalid" not in unknown_with_analysis
        assert "BAD: Password older than pwdLastSet" in unknown_with_analysis
        assert "BLOCKED" in blocked
        assert "Invalid" not in blocked
        assert "INVALID (wrong password)" in invalid
        assert "STALE (password changed after last successful run)" in stale
        assert len({unknown, unknown_with_analysis, blocked, invalid, stale}) == 5

    def test_unknown_and_blocked_do_not_add_outdated_factor(self):
        def severity_for(extra):
            row = {
                "host": "DC01.DOMAIN.COM",
                "path": "\\Task",
                "type": "TIER-0",
                "runas": "DOMAIN\\Admin",
                "credentials_hint": "stored_credentials",
                **extra,
            }
            return calculate_severity(row)

        unknown = severity_for({"cred_status": "unknown", "cred_password_valid": False})
        blocked = severity_for({"cred_status": "blocked", "cred_password_valid": False})
        invalid = severity_for({"cred_status": "invalid", "cred_password_valid": False})

        assert unknown.level == "HIGH"
        assert "Password outdated/invalid" not in unknown.factors
        assert any("unconfirmed" in f for f in unknown.factors)
        assert blocked.level == "HIGH"
        assert "Password outdated/invalid" not in blocked.factors
        assert any("blocked" in f.lower() for f in blocked.factors)
        assert invalid.level == "HIGH"
        assert "Password outdated/invalid" in invalid.factors


class TestAttackPathStoredCredentials:
    """Attack Path Summary only claims stored credentials for rows that have them."""

    def test_tier0_without_stored_credentials_not_claimed(self):
        row = {
            "host": "DC01.DOMAIN.COM",
            "path": "\\Task",
            "type": "TIER-0",
            "runas": "DOMAIN\\Administrator",
            "credentials_hint": "no_saved_credentials",
        }
        stats = calculate_statistics([row])
        _, findings = generate_audit_summary([row])

        summary = _generate_attack_path_summary(stats, findings)

        assert "Domain Takeover" not in summary
        assert "Administrator" not in summary

    def test_mixed_tier0_only_lists_stored_credential_accounts(self):
        stored = {
            "host": "DC01.DOMAIN.COM",
            "path": "\\AdminTask",
            "type": "TIER-0",
            "runas": "DOMAIN\\StoredAdmin",
            "credentials_hint": "stored_credentials",
        }
        no_creds = {
            "host": "WS01.DOMAIN.COM",
            "path": "\\NoCredsTask",
            "type": "TIER-0",
            "runas": "DOMAIN\\NoCredsAdmin",
            "credentials_hint": "no_saved_credentials",
        }
        stats = calculate_statistics([stored, no_creds])
        _, findings = generate_audit_summary([stored, no_creds])

        summary = _generate_attack_path_summary(stats, findings)

        assert "Domain Takeover" in summary
        assert "StoredAdmin" in summary
        assert "NoCredsAdmin" not in summary
        assert "with stored credentials" in summary

    def test_priv_without_stored_credentials_not_claimed(self):
        row = {
            "host": "SRV01.DOMAIN.COM",
            "path": "\\Task",
            "type": "PRIV",
            "runas": "DOMAIN\\PrivNoCreds",
            "credentials_hint": "no_saved_credentials",
        }
        stats = calculate_statistics([row])
        _, findings = generate_audit_summary([row])

        summary = _generate_attack_path_summary(stats, findings)

        assert "Lateral Movement" not in summary
        assert "PrivNoCreds" not in summary


class TestCanonicalUsernamePerformance:
    """Username dedup uses a SAM index instead of an O(U^2) scan."""

    def test_5000_unique_accounts_under_budget(self):
        rows = [
            {
                "host": "DC01.DOMAIN.COM",
                "path": f"\\Task{i}",
                "type": "TIER-0",
                "runas": f"DOMAIN\\user{i}",
            }
            for i in range(5000)
        ]

        start = time.perf_counter()
        stats = calculate_statistics(rows)
        elapsed = time.perf_counter() - start

        assert len(stats.tier0_accounts) == 5000
        assert elapsed < 1.5, f"calculate_statistics took {elapsed:.2f}s for 5000 accounts"
