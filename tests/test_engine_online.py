"""
Tests for taskhound/engine/online.py

Focus areas:
- _match_decrypted_password() credential matching logic
- process_target() parameter handling (mocked SMB)
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

from taskhound.engine.online import _is_password_newer_than_last_run, _match_decrypted_password


class TestPasswordNewerThanLastRun:
    """Regression coverage for mixed naive/aware datetime comparisons."""

    def test_aware_pwd_last_set_vs_naive_last_run(self):
        pwd_last_set = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
        last_run = datetime(2026, 12, 1, 12, 0)
        assert _is_password_newer_than_last_run(pwd_last_set, last_run) is True

    def test_naive_pwd_last_set_vs_aware_last_run(self):
        pwd_last_set = datetime(2026, 12, 1, 12, 0)
        last_run = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
        assert _is_password_newer_than_last_run(pwd_last_set, last_run) is False

    def test_different_aware_offsets_normalized_to_utc(self):
        pwd_last_set = datetime(2026, 12, 1, 15, 0, tzinfo=timezone(timedelta(hours=2)))
        last_run = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
        assert _is_password_newer_than_last_run(pwd_last_set, last_run) is True


# Mock credential class to simulate ScheduledTaskCredential
@dataclass
class MockCredential:
    """Mock credential object for testing."""
    username: str | None
    password: str
    task_name: str = "TestTask"
    blob_path: str = "/path/to/blob"
    target: str | None = None


class TestMatchDecryptedPassword:
    """Tests for _match_decrypted_password() function."""

    def test_returns_none_for_empty_creds(self):
        """Should return None when decrypted_creds is empty."""
        result = _match_decrypted_password("highpriv", [])
        assert result is None

    def test_returns_none_for_none_creds(self):
        """Should return None when decrypted_creds is None."""
        result = _match_decrypted_password("highpriv", None)
        assert result is None

    def test_returns_none_for_empty_runas(self):
        """Should return None when runas is empty."""
        creds = [MockCredential(username="highpriv", password="secret")]
        result = _match_decrypted_password("", creds)
        assert result is None

    def test_returns_none_for_none_runas(self):
        """Should return None when runas is None."""
        creds = [MockCredential(username="highpriv", password="secret")]
        result = _match_decrypted_password(None, creds)
        assert result is None

    def test_exact_match_simple_username(self):
        """Should match exact simple username."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_case_insensitive_match(self):
        """Should match case-insensitively."""
        creds = [MockCredential(username="HighPriv", password="P@ssw0rd")]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_domain_user_exact_match(self):
        """Should match domain\\user format exactly."""
        creds = [MockCredential(username="DOMAIN\\highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password("DOMAIN\\highpriv", creds)
        assert result == "P@ssw0rd"

    def test_cred_has_domain_runas_doesnt(self):
        """Should match when cred has domain but runas doesn't."""
        creds = [MockCredential(username="DOMAIN\\highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_runas_has_domain_cred_doesnt(self):
        """Should match when runas has domain but cred doesn't."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password("DOMAIN\\highpriv", creds)
        assert result == "P@ssw0rd"

    def test_no_match_different_users(self):
        """Should not match different usernames."""
        creds = [MockCredential(username="otheruser", password="P@ssw0rd")]
        result = _match_decrypted_password("highpriv", creds)
        assert result is None

    def test_skip_cred_with_none_username(self):
        """Should skip credentials with None username."""
        creds = [
            MockCredential(username=None, password="ignored"),
            MockCredential(username="highpriv", password="P@ssw0rd"),
        ]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_first_match_wins(self):
        """Should return first matching credential's password."""
        creds = [
            MockCredential(username="highpriv", password="FirstPassword"),
            MockCredential(username="highpriv", password="SecondPassword"),
        ]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "FirstPassword"

    def test_multiple_creds_finds_correct_one(self):
        """Should find correct match among multiple credentials."""
        creds = [
            MockCredential(username="admin", password="AdminPass"),
            MockCredential(username="highpriv", password="HighPrivPass"),
            MockCredential(username="lowpriv", password="LowPrivPass"),
        ]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "HighPrivPass"


class TestMatchDecryptedPasswordWithSID:
    """Tests for _match_decrypted_password() with SID resolution."""

    def test_sid_without_resolved_runas_returns_none(self):
        """Should return None when runas is SID and no resolved_runas provided."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd")]
        # Raw SID with no resolution
        result = _match_decrypted_password(
            "S-1-5-21-3211413907-14631080-1147255650-1102",
            creds,
            resolved_runas=None
        )
        assert result is None

    def test_sid_with_resolved_runas_matches(self):
        """Should match when SID is resolved via resolved_runas."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password(
            "S-1-5-21-3211413907-14631080-1147255650-1102",
            creds,
            resolved_runas="highpriv"
        )
        assert result == "P@ssw0rd"

    def test_sid_with_domain_resolved_runas_matches(self):
        """Should match when resolved_runas includes domain."""
        creds = [MockCredential(username="DOMAIN\\highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password(
            "S-1-5-21-3211413907-14631080-1147255650-1102",
            creds,
            resolved_runas="DOMAIN\\highpriv"
        )
        assert result == "P@ssw0rd"

    def test_sid_resolved_matches_cred_without_domain(self):
        """Should match resolved domain\\user against cred without domain."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password(
            "S-1-5-21-3211413907-14631080-1147255650-1102",
            creds,
            resolved_runas="DOMAIN\\highpriv"
        )
        assert result == "P@ssw0rd"

    def test_resolved_runas_takes_precedence(self):
        """resolved_runas should be tried first for matching."""
        creds = [
            MockCredential(username="resolveduser", password="ResolvedPass"),
            MockCredential(username="rawuser", password="RawPass"),
        ]
        # Non-SID runas with resolved_runas should try resolved first
        result = _match_decrypted_password(
            "rawuser",
            creds,
            resolved_runas="resolveduser"
        )
        assert result == "ResolvedPass"

    def test_non_sid_runas_still_tried_if_resolved_fails(self):
        """Should fall back to runas if resolved_runas doesn't match."""
        creds = [MockCredential(username="rawuser", password="RawPass")]
        result = _match_decrypted_password(
            "rawuser",
            creds,
            resolved_runas="nomatch"
        )
        assert result == "RawPass"


class TestMatchDecryptedPasswordEdgeCases:
    """Edge case tests for _match_decrypted_password()."""

    def test_empty_username_in_cred(self):
        """Should skip credentials with empty username string."""
        creds = [
            MockCredential(username="", password="ignored"),
            MockCredential(username="highpriv", password="P@ssw0rd"),
        ]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_backslash_only_domain(self):
        """Should handle edge case of backslash at start."""
        creds = [MockCredential(username="\\highpriv", password="P@ssw0rd")]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd"

    def test_multiple_backslashes(self):
        """Should handle multiple backslashes (split on last)."""
        # Domain\subdomain\user - split gets 'user' part
        creds = [MockCredential(username="DOMAIN\\SUB\\user", password="P@ssw0rd")]
        result = _match_decrypted_password("user", creds)
        assert result == "P@ssw0rd"

    def test_special_characters_in_username(self):
        """Should match usernames with special characters."""
        creds = [MockCredential(username="high-priv_user$", password="P@ssw0rd")]
        result = _match_decrypted_password("high-priv_user$", creds)
        assert result == "P@ssw0rd"

    def test_unicode_username(self):
        """Should handle unicode characters in usernames."""
        creds = [MockCredential(username="用户名", password="P@ssw0rd")]
        result = _match_decrypted_password("用户名", creds)
        assert result == "P@ssw0rd"

    def test_whitespace_in_username(self):
        """Should match usernames with whitespace."""
        creds = [MockCredential(username="John Doe", password="P@ssw0rd")]
        result = _match_decrypted_password("John Doe", creds)
        assert result == "P@ssw0rd"


class TestMatchDecryptedPasswordRealWorldScenarios:
    """Real-world scenario tests based on actual TaskHound usage."""

    def test_badsuccessor_domain_format(self):
        """Test format seen in badsuccessor.lab environment."""
        creds = [MockCredential(username="badsuccessor\\highpriv", password="P@ssw0rd1339.")]
        result = _match_decrypted_password("BADSUCCESSOR\\highpriv", creds)
        assert result == "P@ssw0rd1339."

    def test_simple_highpriv_match(self):
        """Test simple highpriv match without domain."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd1339.")]
        result = _match_decrypted_password("highpriv", creds)
        assert result == "P@ssw0rd1339."

    def test_administrator_match(self):
        """Test Administrator account match."""
        creds = [MockCredential(username="Administrator", password="P@ssw0rd1337.")]
        result = _match_decrypted_password("Administrator", creds)
        assert result == "P@ssw0rd1337."

    def test_sid_to_highpriv_resolution(self):
        """Test SID-1102 resolving to highpriv."""
        creds = [MockCredential(username="highpriv", password="P@ssw0rd1339.")]
        result = _match_decrypted_password(
            "S-1-5-21-3211413907-14631080-1147255650-1102",
            creds,
            resolved_runas="highpriv"
        )
        assert result == "P@ssw0rd1339."

    def test_lowpriv_domain_match(self):
        """Test lowpriv user with domain prefix."""
        creds = [MockCredential(username="BADSUCCESSOR\\lowpriv", password="P@ssw0rd1337.")]
        result = _match_decrypted_password("BADSUCCESSOR\\lowpriv", creds)
        assert result == "P@ssw0rd1337."

    def test_multiple_accounts_correct_selection(self):
        """Test selecting correct account from multiple credentials."""
        creds = [
            MockCredential(username="BADSUCCESSOR\\lowpriv", password="LowPrivPass"),
            MockCredential(username="BADSUCCESSOR\\highpriv", password="HighPrivPass"),
            MockCredential(username="Administrator", password="AdminPass"),
        ]

        assert _match_decrypted_password("lowpriv", creds) == "LowPrivPass"
        assert _match_decrypted_password("highpriv", creds) == "HighPrivPass"
        assert _match_decrypted_password("Administrator", creds) == "AdminPass"


# ============================================================================
# Regression tests: process_target pipeline deduplication and contracts
# ============================================================================

from types import SimpleNamespace  # noqa: E402
from unittest.mock import MagicMock, patch  # noqa: E402

from taskhound.auth import AuthContext  # noqa: E402
from taskhound.engine.online import process_target  # noqa: E402


def _task_xml(runas: str = "CORP\\user", logon_type: str = "Password") -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
    <Author>CORP\\admin</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{runas}</UserId>
      <LogonType>{logon_type}</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Windows\\System32\\cmd.exe</Command>
    </Exec>
  </Actions>
</Task>
""".encode()


def _run_process_target(items, *, auth=None, enum_users=None, **kwargs):
    auth = auth or AuthContext(username="user", password="pass", domain="CORP", dc_ip="10.0.0.1")
    smb = MagicMock()
    all_rows = []
    with patch("taskhound.engine.online.smb_connect", return_value=smb) as mock_connect, \
         patch("taskhound.engine.online.get_server_fqdn", return_value="HOST.CORP.LAB"), \
         patch("taskhound.engine.online.get_server_sid", return_value="S-1-5-21-1-2-3-1000"), \
         patch("taskhound.engine.online.smb_listdir", return_value=[]), \
         patch("taskhound.engine.online.crawl_tasks", return_value=list(items)), \
         patch("taskhound.engine.online.prefetch_pwd_last_set", return_value={}), \
         patch("taskhound.engine.online.prefetch_tier0_members", return_value={}), \
         patch("taskhound.engine.online.enumerate_local_users", return_value=enum_users or {}) as mock_enum, \
         patch("taskhound.engine.online.perform_credential_validation", return_value={}) as mock_cred, \
         patch("taskhound.utils.cache_manager.get_cache", return_value=None):
        lines, laps_result = process_target("10.0.0.1", all_rows, auth=auth, **kwargs)

    return SimpleNamespace(
        lines=lines,
        rows=all_rows,
        smb=smb,
        smb_connect=mock_connect,
        enum=mock_enum,
        cred=mock_cred,
        laps_result=laps_result,
    )


class TestProcessTargetLocalUsers:
    """SAMR local-user enumeration only runs when requested or needed."""

    def test_skips_when_not_collected_and_no_services(self):
        res = _run_process_target(
            [("Task1", _task_xml())],
            collect_local_users=False,
        )
        res.enum.assert_not_called()

    def test_runs_once_when_collect_local_users_enabled(self):
        res = _run_process_target(
            [("Task1", _task_xml())],
            collect_local_users=True,
        )
        assert res.enum.call_count == 1

    def test_services_reuses_early_enumeration(self):
        with patch("taskhound.engine.helpers.perform_service_enumeration", return_value=[]) as mock_svc:
            res = _run_process_target(
                [("Task1", _task_xml())],
                collect_local_users=False,
                services=True,
                enum_users={"localuser": 500},
            )

        assert res.enum.call_count == 1
        mock_svc.assert_called_once()
        assert mock_svc.call_args.kwargs["local_accounts"] == {"localuser"}


class TestProcessTargetParsing:
    """Each task XML is parsed exactly once across the pipeline."""

    def test_parse_task_xml_called_once_per_task_with_validation(self):
        from taskhound.parsers.task_xml import parse_task_xml as real_parse

        items = [
            ("Task1", _task_xml()),
            ("Task2", _task_xml("CORP\\other")),
        ]
        with patch("taskhound.engine.online.parse_task_xml", wraps=real_parse) as mock_parse:
            res = _run_process_target(items, validate_creds=True)

        assert mock_parse.call_count == len(items)
        # Validation ran using the pre-parsed metadata and got both password tasks.
        res.cred.assert_called_once()
        assert res.cred.call_args.args[1] == ["Task1", "Task2"]


class TestProcessTargetSidResolution:
    """A failed SID resolution must happen only once per task."""

    def test_failed_sid_not_resolved_again_by_printer(self):
        failed_display = "S-1-5-21-1-2-3-1102 (SID - could not resolve)"
        item = ("Task1", _task_xml(runas="S-1-5-21-1-2-3-1102"))

        with patch(
            "taskhound.engine.online.format_runas_with_sid_resolution",
            return_value=(failed_display, None),
        ) as mock_online_resolve, patch(
            "taskhound.output.printer.format_runas_with_sid_resolution",
        ) as mock_printer_resolve:
            res = _run_process_target([item], no_rpc=True)

        assert mock_online_resolve.call_count == 1
        mock_printer_resolve.assert_not_called()
        assert failed_display in "\n".join(res.lines)


class TestProcessTargetContracts:
    """SMB/RPC calls use the explicit credential and session contracts."""

    def test_smb_connect_receives_password_and_hashes_separately(self):
        auth = AuthContext(
            username="user",
            password="P@ss:word",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
            domain="CORP",
            dc_ip="10.0.0.1",
            timeout=33,
        )

        res = _run_process_target([("Task1", _task_xml())], auth=auth)

        kwargs = res.smb_connect.call_args.kwargs
        assert kwargs["password"] == "P@ss:word"
        assert kwargs["hashes"] == auth.hashes
        assert kwargs["timeout"] == 33

    def test_credential_validation_reuses_smb_and_timeout(self):
        auth = AuthContext(username="user", password="pass", domain="CORP", dc_ip="10.0.0.1", timeout=33)

        res = _run_process_target(
            [("Task1", _task_xml())],
            auth=auth,
            validate_creds=True,
        )

        res.cred.assert_called_once()
        kwargs = res.cred.call_args.kwargs
        assert kwargs["smb"] is res.smb
        assert kwargs["timeout"] == 33
