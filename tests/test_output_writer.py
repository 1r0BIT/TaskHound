"""
Test suite for output writer functions.

Tests cover:
- _rows_to_dicts helper function
- write_json function
- write_csv function
- write_rich_plain function
"""

import csv
import io
import json
from unittest.mock import MagicMock, patch

import pytest
from rich.console import Console

from taskhound.models.service import ServiceRow
from taskhound.models.task import TaskRow
from taskhound.output.writer import (
    _format_task_table,
    _format_trigger_display,
    _rows_to_dicts,
    write_csv,
    write_json,
    write_rich_plain,
    write_service_csv,
)


def _render_table(table) -> str:
    """Render a Rich Table to plain text for content assertions."""
    buffer = io.StringIO()
    Console(file=buffer, width=200, force_terminal=False, color_system=None).print(table)
    return buffer.getvalue()

# ============================================================================
# Test Fixtures
# ============================================================================


@pytest.fixture
def temp_output_dir(tmp_path):
    """Create a temporary directory for output files"""
    return tmp_path


@pytest.fixture
def sample_task_dict():
    """Sample task as dictionary"""
    return {
        "host": "DC01.example.com",
        "path": "\\BackupTask",
        "type": "PRIV",
        "runas": "EXAMPLE\\backupuser",
        "command": "backup.exe",
        "arguments": "-full",
        "author": "Administrator",
        "date": "2024-01-15",
        "logon_type": "Password",
        "enabled": "true"
    }


@pytest.fixture
def sample_task_object():
    """Sample task as object with to_dict method"""
    task = MagicMock()
    task.to_dict.return_value = {
        "host": "WS01.example.com",
        "path": "\\MaintTask",
        "type": "TASK"
    }
    return task


# ============================================================================
# Unit Tests: _rows_to_dicts
# ============================================================================


class TestRowsToDicts:
    """Tests for _rows_to_dicts helper function"""

    def test_empty_list(self):
        """Should return empty list for empty input"""
        result = _rows_to_dicts([])
        assert result == []

    def test_dict_passthrough(self, sample_task_dict):
        """Should pass dictionaries through unchanged"""
        result = _rows_to_dicts([sample_task_dict])
        assert result == [sample_task_dict]

    def test_object_with_to_dict(self, sample_task_object):
        """Should call to_dict on objects that have it"""
        result = _rows_to_dicts([sample_task_object])

        sample_task_object.to_dict.assert_called_once()
        assert result == [{"host": "WS01.example.com", "path": "\\MaintTask", "type": "TASK"}]

    def test_mixed_objects_and_dicts(self, sample_task_dict, sample_task_object):
        """Should handle mixed list of dicts and objects"""
        result = _rows_to_dicts([sample_task_dict, sample_task_object])

        assert len(result) == 2
        assert result[0] == sample_task_dict
        assert result[1] == {"host": "WS01.example.com", "path": "\\MaintTask", "type": "TASK"}


# ============================================================================
# Unit Tests: write_json
# ============================================================================


class TestWriteJson:
    """Tests for write_json function"""

    @patch('taskhound.output.writer.good')
    def test_writes_json_file(self, mock_good, temp_output_dir, sample_task_dict):
        """Should write JSON file with proper formatting"""
        output_file = temp_output_dir / "output.json"

        write_json(str(output_file), [sample_task_dict])

        assert output_file.exists()

        with open(output_file) as f:
            data = json.load(f)

        assert len(data) == 1
        assert data[0]["host"] == "DC01.example.com"

    @patch('taskhound.output.writer.good')
    def test_empty_list_writes_empty_array(self, mock_good, temp_output_dir):
        """Should write empty JSON array for empty input"""
        output_file = temp_output_dir / "output.json"

        write_json(str(output_file), [])

        with open(output_file) as f:
            data = json.load(f)

        assert data == []

    @patch('taskhound.output.writer.good')
    def test_json_indented(self, mock_good, temp_output_dir, sample_task_dict):
        """Should write indented JSON for readability"""
        output_file = temp_output_dir / "output.json"

        write_json(str(output_file), [sample_task_dict])

        content = output_file.read_text()
        # Indented JSON has newlines and spaces
        assert "\n" in content
        assert "  " in content

    @patch('taskhound.output.writer.good')
    def test_converts_objects(self, mock_good, temp_output_dir, sample_task_object):
        """Should convert objects with to_dict method"""
        output_file = temp_output_dir / "output.json"

        write_json(str(output_file), [sample_task_object])

        with open(output_file) as f:
            data = json.load(f)

        assert data[0]["host"] == "WS01.example.com"

    @patch('taskhound.output.writer.good')
    def test_logs_success_message(self, mock_good, temp_output_dir):
        """Should log success message"""
        output_file = temp_output_dir / "output.json"

        write_json(str(output_file), [])

        mock_good.assert_called_once()
        call_arg = mock_good.call_args[0][0]
        assert "Wrote JSON results to" in call_arg


# ============================================================================
# Unit Tests: write_csv
# ============================================================================


class TestWriteCsv:
    """Tests for write_csv function"""

    @patch('taskhound.output.writer.good')
    def test_extra_field_does_not_crash(self, mock_good, temp_output_dir):
        """Rows carrying fields absent from _TASK_CSV_FIELDS (e.g. resolved_runas_sid,
        a TaskRow attribute) must be dropped, not raise. Regression: write_csv used to
        crash with ValueError on the live task path (missing extrasaction='ignore')."""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [{"host": "DC01", "runas": "svc", "resolved_runas_sid": "S-1-5-21-1-2-3-1104"}])

        assert output_file.exists()
        with open(output_file) as f:
            rows = list(csv.DictReader(f))
        assert len(rows) == 1
        assert rows[0]["host"] == "DC01"
        assert "resolved_runas_sid" not in rows[0]  # dropped, not a column

    @patch('taskhound.output.writer.good')
    def test_writes_csv_file(self, mock_good, temp_output_dir, sample_task_dict):
        """Should write CSV file with headers"""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [sample_task_dict])

        assert output_file.exists()

        with open(output_file) as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 1
        assert rows[0]["host"] == "DC01.example.com"

    @patch('taskhound.output.writer.good')
    def test_csv_headers_present(self, mock_good, temp_output_dir):
        """Should write CSV with all expected headers"""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [])

        with open(output_file) as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames

        expected_fields = [
            "host", "target_ip", "computer_sid", "path", "type",
            "runas", "command", "arguments", "author", "date",
            "logon_type", "enabled", "trigger_type"
        ]
        for field in expected_fields:
            assert field in fieldnames

    @patch('taskhound.output.writer.good')
    def test_empty_list_writes_headers_only(self, mock_good, temp_output_dir):
        """Should write headers even with empty input"""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [])

        content = output_file.read_text()
        assert "host" in content
        assert "path" in content

    @patch('taskhound.output.writer.good')
    def test_converts_objects(self, mock_good, temp_output_dir, sample_task_object):
        """Should convert objects with to_dict method"""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [sample_task_object])

        with open(output_file) as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert rows[0]["host"] == "WS01.example.com"

    @patch('taskhound.output.writer.good')
    def test_logs_success_message(self, mock_good, temp_output_dir):
        """Should log success message"""
        output_file = temp_output_dir / "output.csv"

        write_csv(str(output_file), [])

        mock_good.assert_called_once()
        call_arg = mock_good.call_args[0][0]
        assert "Wrote CSV results to" in call_arg

    @patch('taskhound.output.writer.good')
    def test_multiple_rows(self, mock_good, temp_output_dir, sample_task_dict):
        """Should handle multiple rows"""
        output_file = temp_output_dir / "output.csv"

        task2 = sample_task_dict.copy()
        task2["host"] = "WS02.example.com"

        write_csv(str(output_file), [sample_task_dict, task2])

        with open(output_file) as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 2
        assert rows[0]["host"] == "DC01.example.com"
        assert rows[1]["host"] == "WS02.example.com"


# ============================================================================
# Unit Tests: write_rich_plain
# ============================================================================


class TestWriteRichPlain:
    """Tests for write_rich_plain function"""

    @patch('taskhound.output.writer.good')
    def test_creates_output_directory(self, mock_good, temp_output_dir):
        """Should create output directory if it doesn't exist"""
        subdir = temp_output_dir / "nested" / "output"
        rows = [{"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"}]

        write_rich_plain(str(subdir), rows)

        assert subdir.exists()

    @patch('taskhound.output.writer.good')
    def test_writes_summary_and_host_dirs(self, mock_good, temp_output_dir):
        """Should write summary.txt and create host subdirectories"""
        rows = [
            {"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"},
            {"host": "DC01.example.com", "path": "\\Task2", "type": "PRIV"},
            {"host": "WS01.example.com", "path": "\\Task3", "type": "TIER-0"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        # Check summary file exists
        assert (temp_output_dir / "summary.txt").exists()
        # Check host subdirectories with tasks.txt
        assert (temp_output_dir / "DC01.example.com" / "tasks.txt").exists()
        assert (temp_output_dir / "WS01.example.com" / "tasks.txt").exists()

    @patch('taskhound.output.writer.good')
    def test_includes_task_type_in_output(self, mock_good, temp_output_dir):
        """Should include task type tags in output"""
        rows = [
            {"host": "DC01.example.com", "path": "\\Task1", "type": "TIER-0", "reason": "High privilege"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        content = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        assert "TIER-0" in content
        assert "Task1" in content

    @patch('taskhound.output.writer.good')
    def test_includes_decrypted_password(self, mock_good, temp_output_dir):
        """Should include decrypted password in output"""
        rows = [
            {
                "host": "DC01.example.com",
                "path": "\\Task1",
                "type": "PRIV",
                "runas": "DOMAIN\\user",
                "decrypted_password": "SecretPass123!",
            },
        ]

        write_rich_plain(str(temp_output_dir), rows)

        # Check in tasks file
        content = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        assert "SecretPass123!" in content
        # Also check in summary
        summary = (temp_output_dir / "summary.txt").read_text()
        assert "SecretPass123!" in summary

    @patch('taskhound.output.writer.good')
    def test_sorts_by_task_type(self, mock_good, temp_output_dir):
        """Should sort tasks with TIER-0 first, then PRIV, then TASK"""
        rows = [
            {"host": "DC01.example.com", "path": "\\TaskNormal", "type": "TASK"},
            {"host": "DC01.example.com", "path": "\\TaskTier0", "type": "TIER-0"},
            {"host": "DC01.example.com", "path": "\\TaskPriv", "type": "PRIV"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        content = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        # TIER-0 should appear before PRIV which should appear before TASK
        tier0_pos = content.find("TaskTier0")
        priv_pos = content.find("TaskPriv")
        task_pos = content.find("TaskNormal")

        assert tier0_pos < priv_pos < task_pos

    @patch('taskhound.output.writer.good')
    def test_handles_taskrow_objects(self, mock_good, temp_output_dir, sample_task_object):
        """Should handle TaskRow objects with to_dict method"""
        sample_task_object.to_dict.return_value = {
            "host": "WS01.example.com",
            "path": "\\MaintTask",
            "type": "TASK"
        }

        write_rich_plain(str(temp_output_dir), [sample_task_object])

        assert (temp_output_dir / "WS01.example.com" / "tasks.txt").exists()
        sample_task_object.to_dict.assert_called()

    @patch('taskhound.output.writer.good')
    def test_logs_success_message(self, mock_good, temp_output_dir):
        """Should log success message with host count"""
        rows = [
            {"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        mock_good.assert_called_once()
        call_arg = mock_good.call_args[0][0]
        assert "Wrote results to" in call_arg
        assert "1 hosts" in call_arg

    @patch('taskhound.output.writer.good')
    def test_handles_failure_type(self, mock_good, temp_output_dir):
        """Should handle FAILURE type tasks"""
        rows = [
            {"host": "DC01.example.com", "path": "", "type": "FAILURE", "reason": "Connection refused"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        content = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        assert "FAILURE" in content
        assert "Connection refused" in content

    @patch('taskhound.output.writer.good')
    def test_summary_contains_stats(self, mock_good, temp_output_dir):
        """Summary file should contain overall statistics"""
        rows = [
            {"host": "DC01.example.com", "path": "\\Task1", "type": "TIER-0"},
            {"host": "DC01.example.com", "path": "\\Task2", "type": "PRIV"},
            {"host": "WS01.example.com", "path": "\\Task3", "type": "TASK"},
        ]

        write_rich_plain(str(temp_output_dir), rows)

        summary = (temp_output_dir / "summary.txt").read_text()
        assert "Hosts Scanned" in summary
        # Summary shows "Tier-0" in table header (title case)
        assert "Tier-0" in summary
        assert "Privileged" in summary


class TestFormatTaskTable:
    """Tests for _format_task_table helper function"""

    def test_tier0_styling(self):
        """Should include TIER-0 tag in header column"""
        table = _format_task_table({"type": "TIER-0", "path": "\\Task1"})
        # Title is now in the column header, not table.title
        assert table.columns[0].header is not None
        assert "TIER-0" in str(table.columns[0].header)

    def test_priv_styling(self):
        """Should include PRIV tag in header column"""
        table = _format_task_table({"type": "PRIV", "path": "\\Task1"})
        assert "PRIV" in str(table.columns[0].header)

    def test_task_styling(self):
        """Should include TASK tag in header column"""
        table = _format_task_table({"type": "TASK", "path": "\\Task1"})
        assert "TASK" in str(table.columns[0].header)

    def test_includes_runas(self):
        """Should include RunAs in table"""
        table = _format_task_table({
            "type": "TASK",
            "path": "\\Task1",
            "runas": "DOMAIN\\user"
        })
        rendered = _render_table(table)
        assert "RunAs" in rendered
        assert "DOMAIN\\user" in rendered

    def test_resolved_runas_display(self):
        """Should format resolved SID with original SID"""
        table = _format_task_table({
            "type": "TASK",
            "path": "\\Task1",
            "runas": "S-1-5-21-123-456-789-1001",
            "resolved_runas": "DOMAIN\\user"
        })
        rendered = _render_table(table)
        assert "DOMAIN\\user" in rendered
        assert "S-1-5-21-123-456-789-1001" in rendered

    def test_trigger_info_calendar(self):
        """Should include trigger information for calendar triggers"""
        table = _format_task_table({
            "type": "TASK",
            "path": "\\Task1",
            "trigger_type": "Calendar",
            "start_boundary": "2024-01-01T08:00:00",
            "interval": "PT30M",
            "days_interval": "1"
        })
        rendered = _render_table(table)
        assert "Trigger" in rendered
        assert "Calendar" in rendered
        assert "2024-01-01 08:00" in rendered
        assert "30min" in rendered
        assert "daily" in rendered

    def test_cred_validation_with_last_run(self):
        """Should include last run time in credential validation output"""
        table = _format_task_table({
            "type": "TASK",
            "path": "\\Task1",
            "cred_status": "valid",
            "cred_password_valid": True,
            "cred_last_run": "2024-01-15T10:30:00",
            "cred_return_code": "0x0"
        })
        rendered = _render_table(table)
        assert "Cred Validation" in rendered
        assert "VALID" in rendered
        assert "Last Run" in rendered
        assert "2024-01-15T10:30:00" in rendered
        assert "Return Code" in rendered
        assert "0x0" in rendered

    def test_trigger_display_formatting(self):
        """Should format trigger display with details"""
        # Calendar with interval
        result = _format_trigger_display({
            "trigger_type": "Calendar",
            "interval": "PT5M",
            "days_interval": "1"
        })
        assert "Calendar" in result
        assert "5min" in result
        assert "daily" in result

        # Time trigger with start boundary
        result = _format_trigger_display({
            "trigger_type": "Time",
            "start_boundary": "2024-01-01T08:00:00"
        })
        assert "Time" in result
        assert "2024-01-01" in result


class TestSkippedRowsPlain:
    """SKIPPED rows are omitted from plain/summary output but kept in raw exports."""

    @patch("taskhound.output.writer.good")
    def test_skipped_rows_excluded_from_plain_output(self, mock_good, temp_output_dir):
        skipped = TaskRow.skipped("DUP.example.com", "Duplicate of DC01", target_ip="10.0.0.2")
        normal = {"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"}

        write_rich_plain(str(temp_output_dir), [skipped, normal])

        assert not (temp_output_dir / "DUP.example.com").exists()
        summary = (temp_output_dir / "summary.txt").read_text()
        assert "DUP.example.com" not in summary
        assert "Duplicate of DC01" not in summary
        assert "Hosts Scanned  : 1" in summary
        tasks = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        assert "Task1" in tasks

    @patch("taskhound.output.writer.good")
    def test_skipped_row_not_counted_on_same_host(self, mock_good, temp_output_dir):
        skipped = TaskRow.skipped("DC01.example.com", "Duplicate of DC02")
        normal = {"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"}

        write_rich_plain(str(temp_output_dir), [skipped, normal])

        summary = (temp_output_dir / "summary.txt").read_text()
        assert "Regular Tasks  : 1" in summary
        tasks = (temp_output_dir / "DC01.example.com" / "tasks.txt").read_text()
        assert "Duplicate of DC02" not in tasks
        assert tasks.count("Task1") >= 1

    @patch("taskhound.output.writer.good")
    def test_skipped_service_rows_excluded_from_plain_output(self, mock_good, temp_output_dir):
        skipped = ServiceRow.skipped("DUP.example.com", "Duplicate of DC01")
        normal = ServiceRow(host="DC01.example.com", service_name="MSSQLSERVER", type="TIER-0", start_name="CORP\\sqladmin")

        write_rich_plain(str(temp_output_dir), [], service_rows=[skipped, normal])

        assert not (temp_output_dir / "DUP.example.com").exists()
        summary = (temp_output_dir / "summary.txt").read_text()
        assert "DUP.example.com" not in summary
        assert "Services Found : 1" in summary
        assert "Services Found : 2" not in summary
        services = (temp_output_dir / "DC01.example.com" / "services.txt").read_text()
        assert "MSSQLSERVER" in services

    @patch("taskhound.output.writer.good")
    def test_raw_exports_retain_skipped_rows(self, mock_good, temp_output_dir):
        skipped = TaskRow.skipped("DUP.example.com", "Duplicate of DC01")
        normal = {"host": "DC01.example.com", "path": "\\Task1", "type": "TASK"}

        json_path = temp_output_dir / "results.json"
        csv_path = temp_output_dir / "results.csv"
        svc_json_path = temp_output_dir / "services.json"
        svc_csv_path = temp_output_dir / "services.csv"
        skipped_svc = ServiceRow.skipped("DUP.example.com", "Duplicate of DC01")

        write_json(str(json_path), [skipped, normal])
        write_csv(str(csv_path), [skipped, normal])
        write_json(str(svc_json_path), [skipped_svc])
        write_service_csv(str(svc_csv_path), [skipped_svc])

        with open(json_path) as f:
            data = json.load(f)
        assert [row["type"] for row in data] == ["SKIPPED", "TASK"]

        with open(csv_path) as f:
            rows = list(csv.DictReader(f))
        assert [row["type"] for row in rows] == ["SKIPPED", "TASK"]

        with open(svc_json_path) as f:
            svc_data = json.load(f)
        assert svc_data[0]["type"] == "SKIPPED"

        with open(svc_csv_path) as f:
            svc_rows = list(csv.DictReader(f))
        assert svc_rows[0]["type"] == "SKIPPED"
        assert "resolved_runas" not in svc_rows[0]


class TestWriteRichPlainServices:
    """Plain output renders service findings and counts."""

    @patch("taskhound.output.writer.good")
    def test_services_only_plain_output(self, mock_good, temp_output_dir):
        rows = [
            ServiceRow(
                host="dc01.corp.local",
                service_name="MSSQLSERVER",
                display_name="SQL Server",
                start_name="CORP\\sqladmin",
                binary_path="C:\\SQL\\sqlservr.exe",
                start_type="Auto",
                service_type="Win32OwnProcess",
                state="Running",
                type="TIER-0",
                reason="Domain Admins",
            ),
            ServiceRow(
                host="dc01.corp.local",
                service_name="AppPool",
                display_name="App Pool",
                start_name="CORP\\webapp$",
                binary_path="C:\\app\\svc.exe",
                type="SERVICE",
                is_gmsa=True,
                decrypted_password="SvcSecret123!",
            ),
        ]

        write_rich_plain(str(temp_output_dir), [], service_rows=rows)

        assert not (temp_output_dir / "dc01.corp.local" / "tasks.txt").exists()
        services = (temp_output_dir / "dc01.corp.local" / "services.txt").read_text()
        assert "MSSQLSERVER" in services
        assert "TIER-0 SERVICE" in services
        assert "CORP\\sqladmin" in services
        assert "AppPool" in services
        assert "SERVICE" in services
        assert "gMSA" in services
        assert "SvcSecret123!" in services

        summary = (temp_output_dir / "summary.txt").read_text()
        assert "Hosts Scanned  : 1" in summary
        assert "Services Found : 2" in summary
        assert "Services" in summary
        assert "dc01.corp.local" in summary
        assert "SvcSecret123!" in summary
        mock_good.assert_called_once()
        assert "1 hosts" in mock_good.call_args[0][0]

    @patch("taskhound.output.writer.good")
    def test_plain_output_renders_tasks_and_services_for_same_host(self, mock_good, temp_output_dir):
        tasks = [{"host": "dc01.corp.local", "path": "\\Task1", "type": "TASK"}]
        services = [
            ServiceRow(
                host="dc01.corp.local",
                service_name="MSSQLSERVER",
                start_name="CORP\\sqladmin",
                type="PRIV",
            )
        ]

        write_rich_plain(str(temp_output_dir), tasks, service_rows=services)

        host_dir = temp_output_dir / "dc01.corp.local"
        assert (host_dir / "tasks.txt").exists()
        assert (host_dir / "services.txt").exists()
        summary = (temp_output_dir / "summary.txt").read_text()
        assert "Regular Tasks  : 1" in summary
        assert "Services Found : 1" in summary
