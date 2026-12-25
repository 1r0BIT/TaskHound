"""
Test suite for engine helper functions.

Tests cover:
- sort_tasks_by_priority function
- Task block parsing and grouping
- Priority ordering (TIER-0 > PRIV > TASK)
"""


from unittest.mock import MagicMock, patch

from taskhound.engine.helpers import (
    _compute_gmsa_hmac,
    _map_lsa_creds_to_service_rows,
    _match_gmsa_ntlm_hash,
    perform_credential_validation,
    prefetch_pwd_last_set,
    sort_tasks_by_priority,
)
from taskhound.lsa.extractor import ServiceCredential
from taskhound.models.service import ServiceRow

# ============================================================================
# Unit Tests: sort_tasks_by_priority
# ============================================================================


class TestSortTasksByPriority:
    """Tests for sort_tasks_by_priority function"""

    def test_empty_list(self):
        """Should return empty list for empty input"""
        result = sort_tasks_by_priority([])
        assert result == []

    def test_single_tier0_block(self):
        """Should return single TIER-0 block unchanged"""
        lines = [
            "\n[TIER-0] High Priority Task",
            "  - Task details here",
            "  - More details"
        ]
        result = sort_tasks_by_priority(lines)
        assert result == lines

    def test_single_priv_block(self):
        """Should return single PRIV block unchanged"""
        lines = [
            "\n[PRIV] Privileged Task",
            "  - Task details"
        ]
        result = sort_tasks_by_priority(lines)
        assert result == lines

    def test_single_task_block(self):
        """Should return single TASK block unchanged"""
        lines = [
            "\n[TASK] Regular Task",
            "  - Task details"
        ]
        result = sort_tasks_by_priority(lines)
        assert result == lines

    def test_tier0_sorted_first(self):
        """TIER-0 should be sorted before PRIV"""
        lines = [
            "\n[PRIV] Privileged Task",
            "  - PRIV details",
            "\n[TIER-0] High Priority Task",
            "  - TIER-0 details"
        ]
        result = sort_tasks_by_priority(lines)

        # TIER-0 should come first
        assert "[TIER-0]" in result[0]
        assert "[PRIV]" in result[2]

    def test_priv_sorted_before_task(self):
        """PRIV should be sorted before TASK"""
        lines = [
            "\n[TASK] Regular Task",
            "  - TASK details",
            "\n[PRIV] Privileged Task",
            "  - PRIV details"
        ]
        result = sort_tasks_by_priority(lines)

        # PRIV should come first
        assert "[PRIV]" in result[0]
        assert "[TASK]" in result[2]

    def test_full_priority_order(self):
        """Should sort in order: TIER-0 > PRIV > TASK"""
        lines = [
            "\n[TASK] Regular Task",
            "  - TASK details",
            "\n[TIER-0] High Priority Task",
            "  - TIER-0 details",
            "\n[PRIV] Privileged Task",
            "  - PRIV details"
        ]
        result = sort_tasks_by_priority(lines)

        # Check order
        tier0_index = next(i for i, line in enumerate(result) if "[TIER-0]" in line)
        priv_index = next(i for i, line in enumerate(result) if "[PRIV]" in line)
        task_index = next(i for i, line in enumerate(result) if "[TASK]" in line)

        assert tier0_index < priv_index < task_index

    def test_multiple_same_priority(self):
        """Should handle multiple blocks of same priority"""
        lines = [
            "\n[TASK] Task 1",
            "  - Task 1 details",
            "\n[TASK] Task 2",
            "  - Task 2 details",
            "\n[TIER-0] Important",
            "  - Important details"
        ]
        result = sort_tasks_by_priority(lines)

        # TIER-0 should be first
        assert "[TIER-0]" in result[0]

    def test_preserves_block_content(self):
        """Should preserve all lines within a block"""
        lines = [
            "\n[PRIV] Task",
            "  Line 1",
            "  Line 2",
            "  Line 3",
            "\n[TIER-0] Another Task",
            "  Important Line"
        ]
        result = sort_tasks_by_priority(lines)

        # All original lines should be present
        assert len(result) == len(lines)
        assert "Line 1" in result[3]  # Should be after TIER-0 block
        assert "Line 2" in result[4]
        assert "Line 3" in result[5]

    def test_unknown_header_sorted_last(self):
        """Unknown headers should be sorted last"""
        lines = [
            "\n[TIER-0] Important Task",
            "  - Details",
            "\n[UNKNOWN] Mystery Task",
            "  - Mystery details"
        ]
        result = sort_tasks_by_priority(lines)

        # TIER-0 should be first, UNKNOWN last
        assert "[TIER-0]" in result[0]
        assert "[UNKNOWN]" in result[2]

    def test_lines_without_header_grouped(self):
        """Lines without headers should be grouped together"""
        lines = [
            "Initial line without header",
            "\n[TASK] Task Block",
            "  - Task details"
        ]
        result = sort_tasks_by_priority(lines)

        # Should preserve structure
        assert len(result) == len(lines)

    def test_none_input_handled(self):
        """Should handle None-like falsy input"""
        result = sort_tasks_by_priority([])
        assert result == []

    def test_block_with_no_recognized_type(self):
        """Should handle blocks that have no recognized type (TIER-0/PRIV/TASK)."""
        # Lines that form a block but don't match any known type
        lines = [
            "\n[UNKNOWN] Some Task",
            "  - Task details",
            "\n[TIER-0] Priority Task",
            "  - Priority details",
        ]
        result = sort_tasks_by_priority(lines)

        # TIER-0 should come first, unknown type should come last
        tier0_pos = next(i for i, line in enumerate(result) if "[TIER-0]" in line)
        unknown_pos = next(i for i, line in enumerate(result) if "[UNKNOWN]" in line)
        assert tier0_pos < unknown_pos

    def test_complex_multi_block(self):
        """Should handle complex multi-block input"""
        lines = [
            "\n[TASK] Regular Task 1",
            "  - Details 1",
            "  - More details 1",
            "\n[TIER-0] Admin Task",
            "  - Admin details",
            "\n[PRIV] Service Task",
            "  - Service details",
            "\n[TASK] Regular Task 2",
            "  - Details 2"
        ]
        result = sort_tasks_by_priority(lines)

        # Verify ordering
        tier0_pos = next(i for i, line in enumerate(result) if "[TIER-0]" in line)
        priv_pos = next(i for i, line in enumerate(result) if "[PRIV]" in line)

        # All TASK blocks should come after TIER-0 and PRIV
        for i, line in enumerate(result):
            if "[TASK]" in line:
                assert i > tier0_pos
                assert i > priv_pos


# ============================================================================
# Regression tests: RPC validation cleanup, LSA mapping, parsed prefetch
# ============================================================================

class TestPerformCredentialValidation:
    """RPC validation reuses the SMB session and disconnects in finally."""

    def _call(self, session, **kwargs):
        return perform_credential_validation(
            "HOST",
            ["\\Task1"],
            domain="CORP",
            username="user",
            password="pass",
            hashes=None,
            aes_key=None,
            kerberos=False,
            dc_ip=None,
            smb=session,
            timeout=42,
            **kwargs,
        )

    @patch("taskhound.smb.task_rpc.TaskSchedulerRPC")
    @patch("taskhound.engine.helpers.warn")
    def test_disconnects_when_validation_raises(self, mock_warn, mock_rpc_cls):
        session = MagicMock()
        rpc = mock_rpc_cls.return_value
        rpc.connect.return_value = True
        rpc.validate_specific_tasks.side_effect = RuntimeError("RPC pipe broke")

        result = self._call(session)

        assert result == {}
        mock_rpc_cls.assert_called_once()
        assert mock_rpc_cls.call_args.kwargs["smb"] is session
        assert mock_rpc_cls.call_args.kwargs["timeout"] == 42
        rpc.validate_specific_tasks.assert_called_once_with(["\\Task1"])
        rpc.disconnect.assert_called_once()

    @patch("taskhound.smb.task_rpc.TaskSchedulerRPC")
    def test_disconnects_on_success(self, mock_rpc_cls):
        session = MagicMock()
        rpc = mock_rpc_cls.return_value
        rpc.connect.return_value = True
        rpc.validate_specific_tasks.return_value = {}

        result = self._call(session)

        assert result == {}
        rpc.disconnect.assert_called_once()


class TestMapLsaCredsSharedAccount:
    """One account credential maps to every service row sharing the account."""

    def test_maps_account_to_all_shared_rows(self):
        rows = [
            ServiceRow(host="dc01", service_name="WebSvc1", start_name="CORP\\websvc"),
            ServiceRow(host="dc01", service_name="WebSvc2", start_name="CORP\\websvc"),
        ]
        creds = [
            ServiceCredential(service_name="", account="CORP\\websvc", password="Shared!", lsa_secret_name=""),
        ]

        _map_lsa_creds_to_service_rows(rows, creds, "dc01")

        assert rows[0].decrypted_password == "Shared!"
        assert rows[1].decrypted_password == "Shared!"

    def test_exact_service_name_wins_over_account_fallback(self):
        rows = [
            ServiceRow(host="dc01", service_name="AppA", start_name="CORP\\websvc"),
            ServiceRow(host="dc01", service_name="AppB", start_name="CORP\\websvc"),
        ]
        creds = [
            ServiceCredential(service_name="", account="CORP\\websvc", password="Fallback!", lsa_secret_name=""),
            ServiceCredential(service_name="AppB", account="CORP\\websvc", password="Exact!", lsa_secret_name=""),
        ]

        _map_lsa_creds_to_service_rows(rows, creds, "dc01")

        assert rows[0].decrypted_password == "Fallback!"
        assert rows[1].decrypted_password == "Exact!"


class TestPrefetchPwdLastSetParsedItems:
    """Prefetch reuses already-parsed metadata instead of re-parsing XML."""

    @patch("taskhound.resolver.batch_get_user_attributes", return_value={})
    @patch("taskhound.parsers.task_xml.parse_task_xml")
    def test_triple_items_do_not_reparse(self, mock_parse, mock_batch):
        items = [
            ("TaskOne", b"<xml/>", {"runas": "CORP\\user", "logon_type": "Password"}),
        ]

        with patch("taskhound.engine.helpers.info"), patch("taskhound.engine.helpers.warn"):
            prefetch_pwd_last_set(
                "HOST",
                items,
                domain="CORP",
                dc_ip=None,
                username="user",
                password="pass",
                hashes=None,
                kerberos=False,
                aes_key=None,
                ldap_domain=None,
                ldap_user=None,
                ldap_password=None,
                ldap_hashes=None,
                no_ldap=False,
                hv=None,
            )

        mock_parse.assert_not_called()
        mock_batch.assert_called_once()


class TestMatchGmsaNtlmHash:
    """Shared gMSA HMAC matcher used by task and service row mapping."""

    def _creds(self, netbios: str, account: str, ntlm_hash: str):
        from taskhound.lsa.extractor import GMSACredential

        expected = _compute_gmsa_hmac(netbios, account)
        assert expected is not None
        return [GMSACredential(gmsa_id=expected, ntlm_hash=ntlm_hash)]

    def test_matches_prefixed_account(self):
        ntlm_hash = "deadbeef" * 4
        creds = self._creds("LUDUS", "gMSA-Tifa$", ntlm_hash)

        assert _match_gmsa_ntlm_hash("LUDUS\\gMSA-Tifa$", creds) == f"NTLM:{ntlm_hash}"

    def test_matches_bare_account_with_default_netbios(self):
        ntlm_hash = "deadbeef" * 4
        creds = self._creds("LUDUS", "gMSA-Tifa$", ntlm_hash)

        assert _match_gmsa_ntlm_hash("gMSA-Tifa$", creds, default_netbios="LUDUS") == f"NTLM:{ntlm_hash}"

    def test_no_match_returns_none(self):
        creds = self._creds("LUDUS", "gMSA-Other$", "deadbeef" * 4)

        assert _match_gmsa_ntlm_hash("LUDUS\\gMSA-Tifa$", creds) is None
        assert _match_gmsa_ntlm_hash("gMSA-Tifa$", creds) is None  # no default netbios
