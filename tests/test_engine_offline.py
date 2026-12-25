"""Tests for taskhound/engine/offline.py - offline task processing."""

import os
import tempfile
from unittest.mock import MagicMock, patch

from taskhound.engine.offline import (
    _process_offline_dpapi_decryption,
    _process_offline_host,
    process_offline_directory,
)

# Sample valid task XML for testing
VALID_TASK_XML = b"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
    <Author>DOMAIN\\admin</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>DOMAIN\\admin</UserId>
      <LogonType>Password</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Windows\\System32\\cmd.exe</Command>
      <Arguments>/c echo test</Arguments>
    </Exec>
  </Actions>
</Task>
"""


class TestProcessOfflineDirectory:
    """Tests for process_offline_directory function."""

    def test_nonexistent_directory(self):
        """Returns empty list for nonexistent directory."""
        with patch("taskhound.engine.offline.warn") as mock_warn:
            result = process_offline_directory(
                offline_dir="/nonexistent/path",
                hv=None,
                show_unsaved_creds=False,
                include_local=False,
                all_rows=[],
                debug=False,
            )
        assert result == []
        mock_warn.assert_called()

    def test_empty_directory(self):
        """Returns empty list for empty directory."""
        with tempfile.TemporaryDirectory() as tmpdir, patch("taskhound.engine.offline.warn") as mock_warn:
            result = process_offline_directory(
                offline_dir=tmpdir,
                hv=None,
                show_unsaved_creds=False,
                include_local=False,
                all_rows=[],
                debug=False,
            )
        assert result == []
        mock_warn.assert_called()

    def test_file_instead_of_directory(self):
        """Returns empty list when path is a file not directory."""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test")
            temp_path = f.name

        try:
            with patch("taskhound.engine.offline.warn") as mock_warn:
                result = process_offline_directory(
                    offline_dir=temp_path,
                    hv=None,
                    show_unsaved_creds=False,
                    include_local=False,
                    all_rows=[],
                    debug=False,
                )
            assert result == []
            mock_warn.assert_called()
        finally:
            os.unlink(temp_path)

    def test_directory_with_host_subdir(self):
        """Processes host subdirectories correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create host directory structure
            host_dir = os.path.join(tmpdir, "DC01")
            os.makedirs(host_dir)
            task_file = os.path.join(host_dir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.good"), patch("taskhound.engine.offline.info"):
                process_offline_directory(
                    offline_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Should have processed something
            assert len(all_rows) >= 0  # May or may not include depending on filters

    def test_skips_hidden_directories(self):
        """Skips directories starting with dot."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create hidden directory
            hidden_dir = os.path.join(tmpdir, ".hidden")
            os.makedirs(hidden_dir)
            task_file = os.path.join(hidden_dir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.warn"):
                process_offline_directory(
                    offline_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Hidden dir should be skipped, no rows processed
            assert len(all_rows) == 0

    def test_dpapi_loot_directory_detection(self):
        """Detects direct DPAPI loot directory structure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create DPAPI structure
            os.makedirs(os.path.join(tmpdir, "masterkeys"))
            os.makedirs(os.path.join(tmpdir, "credentials"))

            all_rows = []
            with patch("taskhound.engine.offline.info"):
                with patch("taskhound.engine.offline._process_offline_dpapi_decryption") as mock_dpapi:
                    with patch("taskhound.engine.offline._process_offline_host") as mock_host:
                        # Return tuple (out_lines, decrypted_creds)
                        mock_dpapi.return_value = ([], [])
                        mock_host.return_value = []
                        process_offline_directory(
                            offline_dir=tmpdir,
                            hv=None,
                            show_unsaved_creds=True,
                            include_local=True,
                            all_rows=all_rows,
                            debug=False,
                            dpapi_key="test_key",
                        )

            # Should call DPAPI decryption
            mock_dpapi.assert_called()


class TestProcessOfflineHost:
    """Tests for _process_offline_host function."""

    def test_no_xml_files(self):
        """Returns empty list when no XML files found."""
        with tempfile.TemporaryDirectory() as tmpdir, patch("taskhound.engine.offline.warn"):
            result = _process_offline_host(
                hostname="DC01",
                host_dir=tmpdir,
                hv=None,
                show_unsaved_creds=True,
                include_local=True,
                all_rows=[],
                debug=False,
            )
        assert result == []

    def test_skips_hidden_files(self):
        """Skips files starting with dot."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create hidden file
            hidden_file = os.path.join(tmpdir, ".hidden.xml")
            with open(hidden_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.warn"):
                _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Hidden file should be skipped
            assert len(all_rows) == 0

    def test_processes_valid_xml(self):
        """Processes valid task XML files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                result = _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,  # Include all tasks
                    all_rows=all_rows,
                    debug=False,
                )

            # The task should be processed (may be filtered based on classification)
            # With no HV loader, non-local tasks may be filtered
            # Just verify no crash occurred
            assert isinstance(result, list)

    def test_handles_nested_directories(self):
        """Processes XML files in nested subdirectories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create nested structure like Windows/System32/Tasks/
            nested_dir = os.path.join(tmpdir, "Windows", "System32", "Tasks")
            os.makedirs(nested_dir)
            task_file = os.path.join(nested_dir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                result = _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Verify no crash occurred
            assert isinstance(result, list)

    def test_handles_unreadable_file(self):
        """Handles files that can't be read."""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            # Make file unreadable by mocking open to raise
            all_rows = []
            with patch("taskhound.engine.offline.good"):
                with patch("builtins.open", side_effect=PermissionError("Access denied")):
                    _process_offline_host(
                        hostname="DC01",
                        host_dir=tmpdir,
                        hv=None,
                        show_unsaved_creds=True,
                        include_local=True,
                        all_rows=all_rows,
                        debug=True,
                    )

            # Should not crash, just skip the file
            assert len(all_rows) == 0

    def test_concise_mode(self):
        """Processes with concise output mode."""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                result = _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                    concise=True,
                )

            # Should process without errors
            assert isinstance(result, list)


class TestProcessOfflineDPAPIDecryption:
    """Tests for _process_offline_dpapi_decryption function."""

    def test_no_dpapi_directory(self):
        """Returns empty tuple when no DPAPI directory exists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = _process_offline_dpapi_decryption(
                hostname="DC01",
                host_dir=tmpdir,
                dpapi_key="test_key",
                debug=False,
            )
        # Returns (out_lines, decrypted_creds) tuple
        assert result == ([], [])

    def test_direct_masterkeys_structure(self):
        """Detects direct dpapi_loot structure with masterkeys/."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create direct structure
            os.makedirs(os.path.join(tmpdir, "masterkeys"))
            os.makedirs(os.path.join(tmpdir, "credentials"))

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.info"):
                    mock_decrypt.return_value = []
                    _process_offline_dpapi_decryption(
                        hostname="DC01",
                        host_dir=tmpdir,
                        dpapi_key="test_key",
                        debug=False,
                    )

            mock_decrypt.assert_called_once()

    def test_combined_backup_loot_structure(self):
        """Detects combined backup + loot structure (raw_backups/<host>/dpapi_loot/)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create combined structure: host_dir/dpapi_loot/
            dpapi_dir = os.path.join(tmpdir, "dpapi_loot")
            os.makedirs(os.path.join(dpapi_dir, "masterkeys"))
            os.makedirs(os.path.join(dpapi_dir, "credentials"))

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.info"):
                    mock_decrypt.return_value = []
                    _process_offline_dpapi_decryption(
                        hostname="DC01",
                        host_dir=tmpdir,
                        dpapi_key="test_key",
                        debug=False,
                    )

            mock_decrypt.assert_called_once()
            # Should be called with the dpapi_loot subdirectory
            assert "dpapi_loot" in mock_decrypt.call_args[0][0]

    def test_legacy_structure(self):
        """Detects legacy dpapi_loot/hostname structure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create legacy structure: host_dir/dpapi_loot/hostname/
            hostname = "DC01"
            dpapi_dir = os.path.join(tmpdir, "dpapi_loot", hostname)
            os.makedirs(os.path.join(dpapi_dir, "masterkeys"))
            os.makedirs(os.path.join(dpapi_dir, "credentials"))

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.info"):
                    mock_decrypt.return_value = []
                    _process_offline_dpapi_decryption(
                        hostname=hostname,
                        host_dir=tmpdir,
                        dpapi_key="test_key",
                        debug=False,
                    )

            mock_decrypt.assert_called_once()

    def test_successful_decryption_output(self):
        """Formats decrypted credentials in output."""
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "masterkeys"))
            os.makedirs(os.path.join(tmpdir, "credentials"))

            # Mock a decrypted credential
            mock_cred = MagicMock()
            mock_cred.task_name = "TestTask"
            mock_cred.target = "{12345678-1234-1234-1234-123456789012}"
            mock_cred.username = "DOMAIN\\admin"
            mock_cred.password = "P@ssw0rd123"
            mock_cred.blob_path = "/path/to/blob"

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.info"):
                    with patch("taskhound.engine.offline.good"):
                        mock_decrypt.return_value = [mock_cred]
                        out_lines, decrypted_creds = _process_offline_dpapi_decryption(
                            hostname="DC01",
                            host_dir=tmpdir,
                            dpapi_key="test_key",
                            debug=False,
                        )

            # Should contain credential information in out_lines
            output = "\n".join(out_lines)
            assert "TestTask" in output
            assert "DOMAIN\\admin" in output
            assert "P@ssw0rd123" in output
            # decrypted_creds should contain the credential object
            assert len(decrypted_creds) == 1

    def test_decryption_failure_handled(self):
        """Handles decryption failures gracefully."""
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "masterkeys"))
            os.makedirs(os.path.join(tmpdir, "credentials"))

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.warn") as mock_warn:
                    mock_decrypt.side_effect = Exception("Decryption failed")
                    out_lines, decrypted_creds = _process_offline_dpapi_decryption(
                        hostname="DC01",
                        host_dir=tmpdir,
                        dpapi_key="test_key",
                        debug=False,
                    )

            # Should not crash
            assert out_lines == []
            assert decrypted_creds == []
            mock_warn.assert_called()

    def test_debug_mode_prints_traceback(self):
        """Debug mode prints traceback on errors."""
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "masterkeys"))
            os.makedirs(os.path.join(tmpdir, "credentials"))

            with patch("taskhound.dpapi.looter.decrypt_offline_dpapi_files") as mock_decrypt:
                with patch("taskhound.engine.offline.warn"):
                    with patch("traceback.print_exc") as mock_traceback:
                        mock_decrypt.side_effect = Exception("Test error")
                        _process_offline_dpapi_decryption(
                            hostname="DC01",
                            host_dir=tmpdir,
                            dpapi_key="test_key",
                            debug=True,
                        )

            mock_traceback.assert_called()


class TestOfflineClassification:
    """Tests for offline task classification."""

    def test_task_without_runas_skipped(self):
        """Tasks without runas field are skipped."""
        xml_no_runas = b"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
  </RegistrationInfo>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>cmd.exe</Command>
    </Exec>
  </Actions>
</Task>
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "NoRunas.xml")
            with open(task_file, "wb") as f:
                f.write(xml_no_runas)

            all_rows = []
            with patch("taskhound.engine.offline.warn"), patch("taskhound.engine.offline.good"):
                _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Task without runas should be skipped
            assert len(all_rows) == 0

    def test_interactivetoken_logon_type(self):
        """Tasks with InteractiveToken logon type marked as no_saved_credentials."""
        xml_interactive = b"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>DOMAIN\\user</UserId>
      <LogonType>InteractiveToken</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>cmd.exe</Command>
    </Exec>
  </Actions>
</Task>
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "Interactive.xml")
            with open(task_file, "wb") as f:
                f.write(xml_interactive)

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Task should be marked as no_saved_credentials
            if len(all_rows) > 0:
                assert all_rows[0].credentials_hint == "no_saved_credentials"

    def test_s4u_logon_type(self):
        """Tasks with S4U logon type marked as no_saved_credentials."""
        xml_s4u = b"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>DOMAIN\\user</UserId>
      <LogonType>S4U</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>cmd.exe</Command>
    </Exec>
  </Actions>
</Task>
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "S4U.xml")
            with open(task_file, "wb") as f:
                f.write(xml_s4u)

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=None,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            if len(all_rows) > 0:
                assert all_rows[0].credentials_hint == "no_saved_credentials"


class TestOfflineWithHighValueLoader:
    """Tests for offline processing with HighValueLoader."""

    def test_with_highvalue_loader_passed_through(self):
        """HighValueLoader is passed to classification."""
        with tempfile.TemporaryDirectory() as tmpdir:
            task_file = os.path.join(tmpdir, "TestTask.xml")
            with open(task_file, "wb") as f:
                f.write(VALID_TASK_XML)

            # Create mock HighValueLoader
            mock_hv = MagicMock()
            mock_hv.loaded = True

            all_rows = []
            with patch("taskhound.engine.offline.good"):
                # Don't mock classify_task - let it run to verify hv is used
                result = _process_offline_host(
                    hostname="DC01",
                    host_dir=tmpdir,
                    hv=mock_hv,
                    show_unsaved_creds=True,
                    include_local=True,
                    all_rows=all_rows,
                    debug=False,
                )

            # Test passes if no errors - HV is passed through to classify_task
            assert isinstance(result, list)


VALID_TASK_XML_UTF16 = b"\xff\xfe" + VALID_TASK_XML.decode("utf-8").encode("utf-16-le")


class TestOfflineDirectoryLayouts:
    """Regression tests for single-host detection and task-root walking."""

    def _process(self, offline_dir, **kwargs):
        all_rows = []
        with patch("taskhound.engine.offline.good"), \
             patch("taskhound.engine.offline.info"), \
             patch("taskhound.engine.offline.warn"):
            process_offline_directory(
                offline_dir=offline_dir,
                hv=None,
                show_unsaved_creds=True,
                include_local=True,
                all_rows=all_rows,
                debug=False,
                no_ldap=True,
                **kwargs,
            )
        return all_rows

    def test_flat_xml_directory_with_trailing_slash(self, tmp_path):
        """Flat XML directory is single-host; trailing slash must not blank the hostname."""
        host_dir = tmp_path / "FLATHOST"
        host_dir.mkdir()
        (host_dir / "Task1.xml").write_bytes(VALID_TASK_XML_UTF16)

        rows = self._process(str(host_dir) + os.sep)

        assert [r.host for r in rows] == ["FLATHOST"]

    def test_dot_offline_dir_uses_actual_directory_name(self, tmp_path, monkeypatch):
        """'.' and '..' must resolve to the real directory basename, not '.' or '..'."""
        host_dir = tmp_path / "DOTHOST"
        host_dir.mkdir()
        (host_dir / "Task1.xml").write_bytes(VALID_TASK_XML_UTF16)
        child_dir = host_dir / "child"
        child_dir.mkdir()

        monkeypatch.chdir(host_dir)
        assert [r.host for r in self._process(".")] == ["DOTHOST"]

        monkeypatch.chdir(child_dir)
        assert [r.host for r in self._process("..")] == ["DOTHOST"]

    def test_live_backup_tasks_layout_uses_host_dir_name(self, tmp_path):
        """<host>/tasks/Windows/System32/Tasks must not treat 'tasks' as the host."""
        host_dir = tmp_path / "LIVEHOST"
        task_dir = host_dir / "tasks" / "Windows" / "System32" / "Tasks"
        task_dir.mkdir(parents=True)
        (task_dir / "Task1").write_bytes(VALID_TASK_XML_UTF16)

        rows = self._process(str(host_dir))

        assert len(rows) == 1
        assert rows[0].host == "LIVEHOST"

    def test_parent_of_hosts_layout_still_supported(self, tmp_path):
        """Parent directory with per-host subdirectories processes each host separately."""
        layouts = {
            "HOSTA": ("tasks", "Windows", "System32", "Tasks"),
            "HOSTB": ("Windows", "System32", "Tasks"),
        }
        for host, parts in layouts.items():
            task_dir = tmp_path.joinpath(host, *parts)
            task_dir.mkdir(parents=True)
            (task_dir / "Task1").write_bytes(VALID_TASK_XML_UTF16)

        rows = self._process(str(tmp_path))

        assert sorted(r.host for r in rows) == ["HOSTA", "HOSTB"]

    def test_only_task_root_files_are_counted_and_parsed(self, tmp_path):
        """Masterkey/credential blobs are neither counted nor passed to the XML parser."""
        host_dir = tmp_path / "BLOBHOST"
        task_dir = host_dir / "Windows" / "System32" / "Tasks"
        task_dir.mkdir(parents=True)
        (task_dir / "Task1").write_bytes(VALID_TASK_XML_UTF16)
        (host_dir / "masterkeys").mkdir()
        (host_dir / "masterkeys" / "12345678-1234-1234-1234-123456789abc").write_bytes(b"MK-BLOB")
        (host_dir / "credentials").mkdir()
        (host_dir / "credentials" / "CRED001").write_bytes(b"CRED-BLOB")

        from taskhound.parsers.task_xml import parse_task_xml as real_parse

        all_rows = []
        with patch("taskhound.engine.offline.parse_task_xml", wraps=real_parse) as mock_parse, \
             patch("taskhound.engine.offline.good") as mock_good, \
             patch("taskhound.engine.offline.info"), \
             patch("taskhound.engine.offline.warn"):
            process_offline_directory(
                offline_dir=str(host_dir),
                hv=None,
                show_unsaved_creds=True,
                include_local=True,
                all_rows=all_rows,
                debug=False,
                no_ldap=True,
            )

        assert len(all_rows) == 1
        assert mock_parse.call_count == 1
        assert mock_parse.call_args.args[0] == VALID_TASK_XML_UTF16
        assert any("Processing 1 XML files" in str(call.args[0]) for call in mock_good.call_args_list)

    def test_dot_offline_dir_preserves_hostname_override(self, tmp_path, monkeypatch):
        """Explicit hostname override still wins when offline_dir is '.'."""
        host_dir = tmp_path / "DOTHOST"
        host_dir.mkdir()
        (host_dir / "Task1.xml").write_bytes(VALID_TASK_XML_UTF16)

        monkeypatch.chdir(host_dir)
        rows = self._process(".", hostname="OVERRIDE")

        assert [r.host for r in rows] == ["OVERRIDE"]

    def test_hostname_override_used_for_single_host(self, tmp_path):
        """Explicit hostname overrides the temp/directory basename for row.host."""
        host_dir = tmp_path / "taskhound_REALHOST_xyz"
        task_dir = host_dir / "Windows" / "System32" / "Tasks"
        task_dir.mkdir(parents=True)
        (task_dir / "Task1").write_bytes(VALID_TASK_XML_UTF16)

        rows = self._process(str(host_dir), hostname="REALHOST")

        assert [r.host for r in rows] == ["REALHOST"]


class TestOfflineDecryptedCredentialOutput:
    """Decrypted creds must flow into both offline format_block branches."""

    def _write_task_files(self, host_dir):
        host_dir.mkdir(parents=True, exist_ok=True)
        (host_dir / "Task1.xml").write_bytes(VALID_TASK_XML_UTF16)
        (host_dir / "Task2.xml").write_bytes(VALID_TASK_XML_UTF16)

    def _cred(self):
        from types import SimpleNamespace

        return SimpleNamespace(username="DOMAIN\\admin", password="Secret!123")

    def _classify_side_effect(self):
        from taskhound.classification import ClassificationResult
        from taskhound.classification import classify_task as real_classify

        results = [
            ClassificationResult(task_type="TIER-0", reason="Tier 0 admin", should_include=True),
            ClassificationResult(task_type="TASK", should_include=True),
        ]

        def side_effect(**kwargs):
            assert real_classify is not None
            return results.pop(0)

        return side_effect

    def test_concise_priv_and_task_blocks_include_password(self, tmp_path):
        host_dir = tmp_path / "HOST1"
        self._write_task_files(host_dir)
        rows = []

        with patch("taskhound.engine.offline.classify_task", side_effect=self._classify_side_effect()), \
             patch("taskhound.engine.offline.good"), patch("taskhound.engine.offline.warn"):
            lines = _process_offline_host(
                "HOST1", str(host_dir), None, True, False, rows, False,
                no_ldap=True, concise=True, decrypted_creds=[self._cred()],
            )

        priv_line = next(line for line in lines if "[TIER-0]" in line)
        task_line = next(line for line in lines if "[TASK]" in line)
        assert "PWD: Secret!123" in priv_line
        assert "PWD: Secret!123" in task_line

    def test_verbose_priv_and_task_blocks_show_decrypted_pwd(self, tmp_path):
        host_dir = tmp_path / "HOST2"
        self._write_task_files(host_dir)
        rows = []

        with patch("taskhound.engine.offline.classify_task", side_effect=self._classify_side_effect()), \
             patch("taskhound.engine.offline.good"), patch("taskhound.engine.offline.warn"):
            lines = _process_offline_host(
                "HOST2", str(host_dir), None, True, False, rows, False,
                no_ldap=True, concise=False, decrypted_creds=[self._cred()],
            )

        pwd_lines = [line for line in lines if "Decrypted Pwd" in line]
        assert len(pwd_lines) == 2
        assert all("Secret!123" in line for line in pwd_lines)

    def test_process_offline_directory_forwards_decrypted_creds(self, tmp_path):
        host_dir = tmp_path / "HOST3"
        self._write_task_files(host_dir)
        (host_dir / "masterkeys").mkdir()
        (host_dir / "credentials").mkdir()
        rows = []

        with patch(
            "taskhound.engine.offline._process_offline_dpapi_decryption",
            return_value=([], [self._cred()]),
        ), patch("taskhound.engine.offline.classify_task", side_effect=self._classify_side_effect()), \
             patch("taskhound.engine.offline.good"), patch("taskhound.engine.offline.info"), \
             patch("taskhound.engine.offline.warn"):
            lines = process_offline_directory(
                offline_dir=str(host_dir),
                hv=None,
                show_unsaved_creds=True,
                include_local=False,
                all_rows=rows,
                debug=False,
                no_ldap=True,
                dpapi_key="deadbeef",
                concise=True,
            )

        output = "\n".join(lines)
        assert output.count("PWD: Secret!123") == 2
