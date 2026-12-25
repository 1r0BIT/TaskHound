"""Tests for taskhound/smb/task_rpc.py module."""

from datetime import datetime
from unittest.mock import Mock, patch

from taskhound.smb.task_rpc import (
    PASSWORD_VALID_CODES,
    TASK_SCHEDULER_CODES,
    CredentialStatus,
    TaskRunInfo,
    TaskSchedulerRPC,
    get_return_code_description,
)


class TestCredentialStatus:
    """Tests for CredentialStatus enum."""

    def test_valid_status(self):
        """Test VALID status value."""
        assert CredentialStatus.VALID.value == "valid"

    def test_valid_restricted_status(self):
        """Test VALID_RESTRICTED status value."""
        assert CredentialStatus.VALID_RESTRICTED.value == "valid_restricted"

    def test_invalid_status(self):
        """Test INVALID status value."""
        assert CredentialStatus.INVALID.value == "invalid"

    def test_blocked_status(self):
        """Test BLOCKED status value."""
        assert CredentialStatus.BLOCKED.value == "blocked"

    def test_unknown_status(self):
        """Test UNKNOWN status value."""
        assert CredentialStatus.UNKNOWN.value == "unknown"

    def test_all_statuses_exist(self):
        """Test all expected statuses exist."""
        expected = {"VALID", "STALE", "VALID_RESTRICTED", "INVALID", "BLOCKED", "UNKNOWN"}
        actual = {s.name for s in CredentialStatus}
        assert actual == expected


class TestTaskRunInfo:
    """Tests for TaskRunInfo dataclass."""

    def test_create_task_run_info(self):
        """Test creating TaskRunInfo dataclass."""
        info = TaskRunInfo(
            task_path="\\TestTask",
            last_run=datetime(2024, 1, 1, 12, 0, 0),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="Task completed successfully",
            password_valid=True,
            task_hijackable=True,
        )
        assert info.task_path == "\\TestTask"
        assert info.last_run == datetime(2024, 1, 1, 12, 0, 0)
        assert info.return_code == 0
        assert info.credential_status == CredentialStatus.VALID
        assert info.status_detail == "Task completed successfully"
        assert info.password_valid is True
        assert info.task_hijackable is True

    def test_task_run_info_with_none_last_run(self):
        """Test TaskRunInfo with None last_run."""
        info = TaskRunInfo(
            task_path="\\TestTask",
            last_run=None,
            return_code=0x00041303,
            credential_status=CredentialStatus.UNKNOWN,
            status_detail="Task has never run",
            password_valid=False,
            task_hijackable=False,
        )
        assert info.last_run is None
        assert info.credential_status == CredentialStatus.UNKNOWN

    def test_task_run_info_blocked(self):
        """Test TaskRunInfo with blocked account."""
        info = TaskRunInfo(
            task_path="\\BlockedTask",
            last_run=datetime(2024, 1, 1),
            return_code=0x80070533,  # ERROR_ACCOUNT_DISABLED
            credential_status=CredentialStatus.BLOCKED,
            status_detail="Account disabled",
            password_valid=False,
            task_hijackable=False,
        )
        assert info.credential_status == CredentialStatus.BLOCKED
        assert info.password_valid is False


class TestReturnCodeSets:
    """Tests for return code sets."""

    def test_password_valid_codes_contains_success(self):
        """Test SUCCESS code is in PASSWORD_VALID_CODES."""
        assert 0x00000000 in PASSWORD_VALID_CODES

    def test_password_valid_codes_contains_file_not_found(self):
        """Test FILE_NOT_FOUND code is in PASSWORD_VALID_CODES."""
        assert 0x00000002 in PASSWORD_VALID_CODES


class TestGetReturnCodeDescription:
    """Tests for get_return_code_description function."""

    def test_success_code(self):
        """Test description for SUCCESS code."""
        desc = get_return_code_description(0x00000000)
        # impacket returns STATUS_SUCCESS for 0x0
        assert "SUCCESS" in desc.upper()

    def test_file_not_found_code(self):
        """Test description for ERROR_FILE_NOT_FOUND code."""
        # Use HRESULT form which maps through impacket's system_errors
        desc = get_return_code_description(0x80070002)
        assert "FILE_NOT_FOUND" in desc.upper() or "NOT_FOUND" in desc.upper()

    def test_logon_failure_code(self):
        """Test description for ERROR_LOGON_FAILURE code."""
        desc = get_return_code_description(0x8007052E)
        # impacket returns the Win32 error name
        assert "LOGON" in desc.upper()

    def test_account_disabled_code(self):
        """Test description for ERROR_ACCOUNT_DISABLED code."""
        # ERROR_ACCOUNT_DISABLED is Win32 0x0533 (1331), HRESULT 0x80070533
        desc = get_return_code_description(0x80070533)
        assert "DISABLED" in desc.upper() or "ACCOUNT" in desc.upper()

    def test_unknown_code(self):
        """Test description for unknown code."""
        desc = get_return_code_description(0x12345678)
        assert "Unknown" in desc
        assert "12345678" in desc.upper()

    def test_all_documented_codes_have_descriptions(self):
        """Test all Task Scheduler codes have descriptions."""
        for code in TASK_SCHEDULER_CODES:
            desc = get_return_code_description(code)
            assert desc != ""

    def test_task_scheduler_code_returns_our_description(self):
        """Test Task Scheduler-specific codes use our descriptions."""
        # SCHED_S_TASK_HAS_NOT_RUN
        desc = get_return_code_description(0x00041303)
        assert desc == "Task not yet run"

    def test_ntstatus_uses_impacket(self):
        """Test NTSTATUS codes are resolved via impacket."""
        # STATUS_LOGON_FAILURE
        desc = get_return_code_description(0xC000006D)
        assert "LOGON" in desc.upper()

    def test_hresult_win32_extraction(self):
        """Test HRESULT codes with Win32 errors extract correctly."""
        # 0x80070533 = HRESULT wrapper of ERROR_ACCOUNT_DISABLED (Win32 0x0533)
        desc = get_return_code_description(0x80070533)
        assert "Unknown" not in desc
        assert "DISABLED" in desc.upper()


class TestTaskSchedulerRPCInit:
    """Tests for TaskSchedulerRPC initialization."""

    def test_init_with_password(self):
        """Test initialization with password."""
        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="password123",
        )
        assert rpc.target == "192.168.1.100"
        assert rpc.domain == "DOMAIN"
        assert rpc.username == "admin"
        assert rpc.password == "password123"
        assert rpc.lm_hash == ""
        assert rpc.nt_hash == ""
        assert rpc._dce is None

    def test_init_with_hashes(self):
        """Test initialization with NTLM hashes."""
        rpc = TaskSchedulerRPC(
            target="dc01.domain.local",
            domain="DOMAIN",
            username="admin",
            password="",
            lm_hash="aad3b435b51404ee",
            nt_hash="8846f7eaee8fb117",
        )
        assert rpc.lm_hash == "aad3b435b51404ee"
        assert rpc.nt_hash == "8846f7eaee8fb117"

    def test_init_ip_target(self):
        """Test initialization with IP address target."""
        rpc = TaskSchedulerRPC(
            target="10.0.0.1",
            domain="CORP",
            username="user",
            password="pass",
        )
        assert rpc.target == "10.0.0.1"

    def test_init_hostname_target(self):
        """Test initialization with hostname target."""
        rpc = TaskSchedulerRPC(
            target="server.corp.local",
            domain="CORP",
            username="user",
            password="pass",
        )
        assert rpc.target == "server.corp.local"


class TestTaskSchedulerRPCDisconnect:
    """Tests for TaskSchedulerRPC disconnect."""

    def test_disconnect_without_connection(self):
        """Test disconnect when not connected."""
        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )
        # Should not raise
        rpc.disconnect()
        assert rpc._dce is None

    def test_disconnect_with_connection(self):
        """Test disconnect with active connection."""
        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )
        rpc._dce = Mock()
        rpc.disconnect()
        assert rpc._dce is None


class TestTaskSchedulerRPCInterpretReturnCode:
    """Tests for TaskSchedulerRPC._interpret_return_code method."""

    def setup_method(self):
        """Set up test fixtures."""
        self.rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )

    def test_interpret_success_code(self):
        """Test interpreting SUCCESS code."""
        last_run = datetime(2024, 1, 1)
        status, valid, hijackable, detail = self.rpc._interpret_return_code(
            0x00000000, last_run
        )
        assert status == CredentialStatus.VALID
        assert valid is True
        assert hijackable is True

    def test_interpret_file_not_found(self):
        """Test interpreting FILE_NOT_FOUND code."""
        last_run = datetime(2024, 1, 1)
        status, valid, hijackable, detail = self.rpc._interpret_return_code(
            0x00000002, last_run
        )
        assert status == CredentialStatus.VALID
        assert valid is True
        assert hijackable is True

    def test_interpret_unknown_code(self):
        """Test interpreting unknown code."""
        last_run = datetime(2024, 1, 1)
        status, valid, hijackable, detail = self.rpc._interpret_return_code(
            0x99999999, last_run
        )
        # Unknown code with task run - assumed valid
        assert status == CredentialStatus.VALID
        assert valid is True

    def test_interpret_none_last_run(self):
        """Test interpreting with None last_run."""
        status, valid, hijackable, detail = self.rpc._interpret_return_code(
            0x00000000, None
        )
        assert status == CredentialStatus.UNKNOWN
        assert valid is False
        assert hijackable is False
        assert "never executed" in detail.lower()

    def test_interpret_dotnet_clr_exception(self):
        """Test interpreting .NET CLR unhandled exception (0xE0434352).

        COR_E_EXCEPTION means the command crashed with a .NET exception,
        but authentication succeeded — the task ran.
        """
        last_run = datetime(2024, 12, 19)
        status, valid, hijackable, detail = self.rpc._interpret_return_code(
            0xE0434352, last_run
        )
        assert status == CredentialStatus.VALID
        assert valid is True
        assert hijackable is True


class TestCredStatusDisplay:
    """Tests for cred_status_display output function."""

    def test_stale_status(self):
        """Test STALE status displays correctly."""
        from taskhound.output import cred_status_display
        result = cred_status_display("stale", False, True, "0xE0434352", None)
        assert "STALE" in result
        assert "password changed" in result.lower()

    def test_valid_not_overridden_by_stale(self):
        """Test that a genuinely VALID status is not affected."""
        from taskhound.output import cred_status_display
        result = cred_status_display("valid", True, True, "0x00000000", None)
        assert result == "VALID"

    def test_unknown_with_bad_pwd_analysis(self):
        """Test UNKNOWN + BAD password analysis shows LIKELY INVALID."""
        from taskhound.output import cred_status_display
        result = cred_status_display("unknown", None, None, None, "BAD: Password could be stale")
        assert "LIKELY INVALID" in result


class TestTaskSchedulerRPCGetTaskRunInfo:
    """Tests for TaskSchedulerRPC.get_task_run_info method."""

    def setup_method(self):
        """Set up test fixtures."""
        self.rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )

    def test_get_task_run_info_not_connected(self):
        """Test get_task_run_info when not connected."""
        result = self.rpc.get_task_run_info("\\TestTask")
        assert result is None

    @patch('taskhound.smb.task_rpc.tsch')
    def test_get_task_run_info_success(self, mock_tsch):
        """Test get_task_run_info with successful response."""
        self.rpc._dce = Mock()

        mock_tsch.hSchRpcGetLastRunInfo.return_value = {
            'pLastRuntime': {
                'wYear': 2024,
                'wMonth': 1,
                'wDay': 15,
                'wHour': 10,
                'wMinute': 30,
                'wSecond': 0,
            },
            'pLastReturnCode': 0x00000000,
        }

        result = self.rpc.get_task_run_info("\\TestTask")

        assert result is not None
        assert result.task_path == "\\TestTask"
        assert result.last_run == datetime(2024, 1, 15, 10, 30, 0)
        assert result.return_code == 0
        assert result.password_valid is True

    @patch('taskhound.smb.task_rpc.tsch')
    def test_get_task_run_info_never_run(self, mock_tsch):
        """Test get_task_run_info when task never ran."""
        self.rpc._dce = Mock()

        mock_tsch.hSchRpcGetLastRunInfo.return_value = {
            'pLastRuntime': {
                'wYear': 0,
                'wMonth': 0,
                'wDay': 0,
                'wHour': 0,
                'wMinute': 0,
                'wSecond': 0,
            },
            'pLastReturnCode': 0,
        }

        result = self.rpc.get_task_run_info("\\TestTask")

        assert result is not None
        assert result.last_run is None
        assert result.credential_status == CredentialStatus.UNKNOWN

    @patch('taskhound.smb.task_rpc.tsch')
    def test_get_task_run_info_exception_not_run(self, mock_tsch):
        """Test get_task_run_info with SCHED_S_TASK_HAS_NOT_RUN exception."""
        self.rpc._dce = Mock()

        mock_tsch.hSchRpcGetLastRunInfo.side_effect = Exception(
            "SCHED_S_TASK_HAS_NOT_RUN"
        )

        result = self.rpc.get_task_run_info("\\TestTask")

        assert result is not None
        assert result.last_run is None
        assert result.return_code == 0x00041303
        assert result.credential_status == CredentialStatus.UNKNOWN

    @patch('taskhound.smb.task_rpc.tsch')
    def test_get_task_run_info_exception_other(self, mock_tsch):
        """Test get_task_run_info with other exception."""
        self.rpc._dce = Mock()

        mock_tsch.hSchRpcGetLastRunInfo.side_effect = Exception("Connection failed")

        result = self.rpc.get_task_run_info("\\TestTask")

        assert result is None


class TestTaskSchedulerRPCValidateSpecificTasks:
    """Tests for TaskSchedulerRPC.validate_specific_tasks method."""

    def setup_method(self):
        """Set up test fixtures."""
        self.rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )
        self.rpc._dce = Mock()

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_smb_path_conversion(self, mock_get_info):
        """Test SMB path to RPC path conversion."""
        mock_get_info.return_value = TaskRunInfo(
            task_path="\\TestTask",
            last_run=datetime(2024, 1, 1),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="OK",
            password_valid=True,
            task_hijackable=True,
        )

        self.rpc.validate_specific_tasks([
            "Windows\\System32\\Tasks\\TestTask"
        ])

        # Should have called with converted RPC path
        mock_get_info.assert_called_once_with("\\TestTask")

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_smb_path_forward_slash(self, mock_get_info):
        """Test SMB path with forward slashes."""
        mock_get_info.return_value = TaskRunInfo(
            task_path="\\TestTask",
            last_run=datetime(2024, 1, 1),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="OK",
            password_valid=True,
            task_hijackable=True,
        )

        self.rpc.validate_specific_tasks([
            "Windows/System32/Tasks/TestTask"
        ])

        mock_get_info.assert_called_once_with("\\TestTask")

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_rpc_path_already_formatted(self, mock_get_info):
        """Test path already in RPC format."""
        mock_get_info.return_value = TaskRunInfo(
            task_path="\\TestTask",
            last_run=datetime(2024, 1, 1),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="OK",
            password_valid=True,
            task_hijackable=True,
        )

        self.rpc.validate_specific_tasks(["\\TestTask"])

        mock_get_info.assert_called_once_with("\\TestTask")

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_multiple_tasks(self, mock_get_info):
        """Test validating multiple tasks."""
        mock_get_info.return_value = TaskRunInfo(
            task_path="\\Task1",
            last_run=datetime(2024, 1, 1),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="OK",
            password_valid=True,
            task_hijackable=True,
        )

        self.rpc.validate_specific_tasks([
            "Windows\\System32\\Tasks\\Task1",
            "Windows\\System32\\Tasks\\Task2",
        ])

        assert mock_get_info.call_count == 2

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_task_returns_none(self, mock_get_info):
        """Test when get_task_run_info returns None."""
        mock_get_info.return_value = None

        results = self.rpc.validate_specific_tasks([
            "Windows\\System32\\Tasks\\NonExistentTask"
        ])

        # Should not add to results
        assert len(results) == 0

    @patch.object(TaskSchedulerRPC, 'get_task_run_info')
    def test_validate_preserves_original_path(self, mock_get_info):
        """Test that results contain original SMB paths only (not duplicated with RPC path)."""
        mock_info = TaskRunInfo(
            task_path="\\TestTask",
            last_run=datetime(2024, 1, 1),
            return_code=0,
            credential_status=CredentialStatus.VALID,
            status_detail="OK",
            password_valid=True,
            task_hijackable=True,
        )
        mock_get_info.return_value = mock_info

        original_path = "Windows\\System32\\Tasks\\TestTask"
        results = self.rpc.validate_specific_tasks([original_path])

        # Should have only the original SMB path (no duplication with RPC path)
        assert original_path in results
        assert len(results) == 1  # Only one entry, not duplicated


class TestTaskSchedulerRPCConnect:
    """Tests for TaskSchedulerRPC.connect method."""

    def setup_method(self):
        """Set up test fixtures."""
        self.rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )

    @patch('taskhound.smb.task_rpc.transport')
    @patch('taskhound.smb.task_rpc.tsch')
    def test_connect_success(self, mock_tsch, mock_transport):
        """Test successful connection."""
        mock_dce = Mock()
        mock_rpc_transport = Mock()
        mock_rpc_transport.get_dce_rpc.return_value = mock_dce
        mock_transport.DCERPCTransportFactory.return_value = mock_rpc_transport

        result = self.rpc.connect()

        assert result is True
        assert self.rpc._dce is mock_dce
        mock_dce.connect.assert_called_once()
        mock_dce.bind.assert_called_once()

    @patch('taskhound.smb.task_rpc.transport')
    def test_connect_failure(self, mock_transport):
        """Test connection failure."""
        mock_transport.DCERPCTransportFactory.side_effect = Exception("Connection refused")

        result = self.rpc.connect()

        assert result is False
        assert self.rpc._dce is None

    @patch('taskhound.smb.task_rpc.transport')
    @patch('taskhound.smb.task_rpc.tsch')
    def test_connect_applies_timeout(self, mock_tsch, mock_transport):
        """Configured timeout must be passed to the transport."""
        mock_dce = Mock()
        mock_rpc_transport = Mock()
        mock_rpc_transport.get_dce_rpc.return_value = mock_dce
        mock_transport.DCERPCTransportFactory.return_value = mock_rpc_transport

        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
            timeout=15,
        )
        assert rpc.connect() is True
        mock_rpc_transport.set_connect_timeout.assert_called_once_with(15)

    @patch('taskhound.smb.task_rpc.transport')
    @patch('taskhound.smb.task_rpc.tsch')
    def test_connect_reuses_existing_smb_session(self, mock_tsch, mock_transport):
        """Supplied SMBConnection is reused for \\pipe\\atsvc."""
        smb = Mock()
        smb.getRemoteName.return_value = "DC01"
        smb.getRemoteHost.return_value = "10.0.0.1"
        mock_dce = Mock()
        mock_rpc_transport = Mock()
        mock_rpc_transport.get_dce_rpc.return_value = mock_dce
        mock_transport.SMBTransport.return_value = mock_rpc_transport

        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
            smb=smb,
            timeout=12,
        )
        assert rpc.connect() is True
        mock_transport.SMBTransport.assert_called_once_with(
            "DC01",
            filename=r"\atsvc",
            smb_connection=smb,
            remote_host="10.0.0.1",
        )
        mock_transport.DCERPCTransportFactory.assert_not_called()
        mock_rpc_transport.set_credentials.assert_not_called()
        mock_rpc_transport.set_connect_timeout.assert_called_once_with(12)

    @patch('taskhound.smb.task_rpc.transport')
    @patch('taskhound.smb.task_rpc.tsch')
    def test_connect_failure_pipe_close_only_for_shared_smb(self, mock_tsch, mock_transport):
        """Failure on a shared SMB session closes only the atsvc pipe handle."""
        smb = Mock()
        smb.getRemoteName.return_value = "DC01"
        smb.getRemoteHost.return_value = "10.0.0.1"
        mock_dce = Mock()
        mock_dce.bind.side_effect = Exception("rpc_s_access_denied")
        tp = Mock()
        tp.get_smb_connection.return_value = smb
        tp._SMBTransport__tid = 5
        tp._SMBTransport__handle = 7
        mock_dce.get_rpc_transport.return_value = tp
        mock_rpc_transport = Mock()
        mock_rpc_transport.get_dce_rpc.return_value = mock_dce
        mock_transport.SMBTransport.return_value = mock_rpc_transport

        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
            smb=smb,
        )
        assert rpc.connect() is False
        assert rpc._dce is None
        smb.closeFile.assert_called_once_with(5, 7)
        mock_dce.disconnect.assert_not_called()

    @patch('taskhound.smb.task_rpc.transport')
    @patch('taskhound.smb.task_rpc.tsch')
    def test_connect_failure_disconnects_own_transport(self, mock_tsch, mock_transport):
        """A dedicated transport is disconnected on connect/bind failure."""
        mock_dce = Mock()
        mock_dce.bind.side_effect = Exception("bind failed")
        mock_rpc_transport = Mock()
        mock_rpc_transport.get_dce_rpc.return_value = mock_dce
        mock_transport.DCERPCTransportFactory.return_value = mock_rpc_transport

        rpc = TaskSchedulerRPC(
            target="192.168.1.100",
            domain="DOMAIN",
            username="admin",
            password="pass",
        )
        assert rpc.connect() is False
        assert rpc._dce is None
        mock_dce.disconnect.assert_called_once()
