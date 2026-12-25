"""Tests for pre-flight credential validation (taskhound.utils.network.preflight_credential_check)."""

from unittest.mock import MagicMock, patch

import pytest

from taskhound.utils.network import preflight_credential_check


class TestPreflightSkipConditions:
    """Tests for conditions that skip the preflight check entirely."""

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_skipped_for_local_auth(self, mock_smb):
        """Local auth (domain='.') should return without calling smb_connect."""
        preflight_credential_check(
            domain=".",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        mock_smb.assert_not_called()

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_skipped_for_none_domain(self, mock_smb):
        """domain=None should return silently without calling smb_connect."""
        preflight_credential_check(
            domain=None,
            username="admin",
            password="pass",
            hashes=None,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        mock_smb.assert_not_called()


class TestPreflightSMBChecks:
    """Tests for SMB credential validation behavior."""

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_exits_on_auth_failure(self, mock_smb):
        """Auth failure (STATUS_LOGON_FAILURE) should call sys.exit(1)."""
        mock_smb.side_effect = Exception("STATUS_LOGON_FAILURE")

        with pytest.raises(SystemExit) as exc_info:
            preflight_credential_check(
                domain="corp.local",
                username="baduser",
                password="wrongpass",
                hashes=None,
                kerberos=False,
                dc_ip="10.0.0.1",
                timeout=5,
            )
        assert exc_info.value.code == 1

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_warns_on_network_error(self, mock_smb):
        """Network errors (Connection refused) should NOT exit, just warn."""
        mock_smb.side_effect = Exception("Connection refused")

        # Should NOT raise SystemExit
        preflight_credential_check(
            domain="corp.local",
            username="user",
            password="pass",
            hashes=None,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_passes_on_success(self, mock_smb):
        """Successful SMB connection should not exit."""
        mock_conn = MagicMock()
        mock_smb.return_value = mock_conn

        # Should NOT raise SystemExit
        preflight_credential_check(
            domain="corp.local",
            username="validuser",
            password="validpass",
            hashes=None,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        mock_conn.close.assert_called_once()

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_passes_password_and_hashes_separately(self, mock_smb):
        """Password and hashes are forwarded as distinct kwargs (no sniffing)."""
        mock_smb.return_value = MagicMock()

        preflight_credential_check(
            domain="corp.local",
            username="user",
            password="P@ss:word",
            hashes=None,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        assert mock_smb.call_args.kwargs["password"] == "P@ss:word"
        assert mock_smb.call_args.kwargs["hashes"] is None

        mock_smb.reset_mock()
        hash_str = "aad3b435b51404eeaad3b435b51404ee:11223344556677889900aabbccddeeff"
        preflight_credential_check(
            domain="corp.local",
            username="user",
            password=None,
            hashes=hash_str,
            kerberos=False,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        assert mock_smb.call_args.kwargs["password"] is None
        assert mock_smb.call_args.kwargs["hashes"] == hash_str


class TestPreflightLDAPChecks:
    """Tests for dedicated LDAP credential validation."""

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_ldap_exits_on_bad_creds(self, mock_smb):
        """LDAP auth failure (invalidCredentials data 52e) should exit."""
        mock_conn = MagicMock()
        mock_smb.return_value = mock_conn

        with patch("taskhound.auth.context.effective_ldap_creds") as mock_eff, \
             patch("impacket.ldap.ldap.LDAPConnection") as mock_ldap_cls:
            # Return effective LDAP creds
            mock_eff.return_value = ("corp.local", "baduser", "badpass", None)
            # LDAP connection raises auth failure
            mock_ldap_conn = MagicMock()
            mock_ldap_cls.return_value = mock_ldap_conn
            mock_ldap_conn.login.side_effect = Exception("invalidCredentials data 52e")

            with pytest.raises(SystemExit) as exc_info:
                preflight_credential_check(
                    domain="corp.local",
                    username="mainuser",
                    password="mainpass",
                    hashes=None,
                    kerberos=False,
                    dc_ip="10.0.0.1",
                    timeout=5,
                    ldap_user="baduser",
                    ldap_password="badpass",
                )
            assert exc_info.value.code == 1

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_ldap_passes_hash_credentials(self, mock_smb):
        """Dedicated LDAP auth must pass parsed --ldap-hashes to LDAPConnection.login."""
        mock_smb.return_value = MagicMock()
        hash_str = "aad3b435b51404eeaad3b435b51404ee:11223344556677889900aabbccddeeff"

        with patch("taskhound.auth.context.effective_ldap_creds") as mock_eff, \
             patch("impacket.ldap.ldap.LDAPConnection") as mock_ldap_cls:
            mock_eff.return_value = ("corp.local", "ldapuser", None, hash_str)
            mock_ldap_conn = MagicMock()
            mock_ldap_cls.return_value = mock_ldap_conn

            preflight_credential_check(
                domain="corp.local",
                username="mainuser",
                password="mainpass",
                hashes=None,
                kerberos=False,
                dc_ip="10.0.0.1",
                timeout=5,
                ldap_user="ldapuser",
                ldap_hashes=hash_str,
            )

            mock_ldap_conn.login.assert_called_once_with(
                "ldapuser",
                "",
                "corp.local",
                lmhash="aad3b435b51404eeaad3b435b51404ee",
                nthash="11223344556677889900aabbccddeeff",
            )
            mock_ldap_conn.search.assert_called_once()

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_ldap_passes_nt_only_hash(self, mock_smb):
        """A lone NT hash (no LM prefix) must be passed as nthash with empty lmhash."""
        mock_smb.return_value = MagicMock()
        nt_hash = "11223344556677889900aabbccddeeff"

        with patch("taskhound.auth.context.effective_ldap_creds") as mock_eff, \
             patch("impacket.ldap.ldap.LDAPConnection") as mock_ldap_cls:
            mock_eff.return_value = ("corp.local", "ldapuser", None, nt_hash)
            mock_ldap_conn = MagicMock()
            mock_ldap_cls.return_value = mock_ldap_conn

            preflight_credential_check(
                domain="corp.local",
                username="mainuser",
                password="mainpass",
                hashes=None,
                kerberos=False,
                dc_ip="10.0.0.1",
                timeout=5,
                ldap_user="ldapuser",
                ldap_hashes=nt_hash,
            )

            mock_ldap_conn.login.assert_called_once_with(
                "ldapuser",
                "",
                "corp.local",
                lmhash="",
                nthash=nt_hash,
            )

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_skips_ldap_when_no_ldap(self, mock_smb):
        """no_ldap=True should skip LDAP check even with ldap_user set."""
        mock_conn = MagicMock()
        mock_smb.return_value = mock_conn

        with patch("impacket.ldap.ldap.LDAPConnection") as mock_ldap_cls:
            preflight_credential_check(
                domain="corp.local",
                username="user",
                password="pass",
                hashes=None,
                kerberos=False,
                dc_ip="10.0.0.1",
                timeout=5,
                ldap_user="someone",
                no_ldap=True,
            )
            # LDAP connection should never be created when no_ldap=True
            mock_ldap_cls.assert_not_called()

    @patch("taskhound.smb.connection.smb_connect")
    def test_preflight_skips_ldap_when_same_creds(self, mock_smb):
        """No ldap_* params means same creds as main -- only SMB check runs."""
        mock_conn = MagicMock()
        mock_smb.return_value = mock_conn

        with patch("impacket.ldap.ldap.LDAPConnection") as mock_ldap_cls:
            preflight_credential_check(
                domain="corp.local",
                username="user",
                password="pass",
                hashes=None,
                kerberos=False,
                dc_ip="10.0.0.1",
                timeout=5,
            )
            # No dedicated LDAP creds, so LDAP connection should NOT be created
            mock_ldap_cls.assert_not_called()


class TestPreflightKerberosTargeting:
    """Kerberos must validate against a DC *hostname*, never a scan target/IP.

    Regression: with -k and no DC hostname, preflight used to fall back to the
    first scan target (e.g. a targets-file path or an IP), producing bogus SMB
    connections and KDC_ERR_S_PRINCIPAL_UNKNOWN.
    """

    @patch("taskhound.utils.network.discover_domain_controllers", return_value=[])
    @patch("taskhound.smb.connection.smb_connect")
    def test_kerberos_ip_only_skips_smb(self, mock_smb, _mock_dcs):
        """Kerberos with only an IP DC (no discoverable hostname) skips the SMB check."""
        preflight_credential_check(
            domain="corp.local",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=True,
            dc_ip="10.0.0.1",
            timeout=5,
        )
        mock_smb.assert_not_called()

    @patch("taskhound.utils.network.discover_domain_controllers", return_value=[])
    @patch("taskhound.smb.connection.smb_connect")
    def test_kerberos_never_uses_scan_target(self, mock_smb, _mock_dcs):
        """Kerberos must not fall back to targets[0] (the old bug)."""
        preflight_credential_check(
            domain="corp.local",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=True,
            dc_ip=None,
            timeout=5,
            targets=["some-targets-file.txt"],
        )
        mock_smb.assert_not_called()

    @patch("taskhound.smb.connection.smb_connect")
    def test_kerberos_uses_dc_hostname(self, mock_smb):
        """Kerberos with a DC hostname validates against that hostname."""
        mock_smb.return_value = MagicMock()
        preflight_credential_check(
            domain="corp.local",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=True,
            dc_ip="dc01.corp.local",
            timeout=5,
        )
        mock_smb.assert_called_once()
        assert mock_smb.call_args.kwargs["target"] == "dc01.corp.local"

    @patch(
        "taskhound.utils.network.discover_domain_controllers",
        return_value=["dc01.corp.local"],
    )
    @patch("taskhound.smb.connection.smb_connect")
    def test_kerberos_discovers_dc_via_dns_srv(self, mock_smb, _mock_dcs):
        """Kerberos with no DC set auto-discovers a DC hostname via DNS SRV."""
        mock_smb.return_value = MagicMock()
        preflight_credential_check(
            domain="corp.local",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=True,
            dc_ip=None,
            timeout=5,
            targets=["10.0.0.5"],
        )
        mock_smb.assert_called_once()
        assert mock_smb.call_args.kwargs["target"] == "dc01.corp.local"

    @patch("taskhound.smb.connection.smb_connect")
    def test_ntlm_still_falls_back_to_scan_target(self, mock_smb):
        """NTLM has no SPN constraint, so the scan-target fallback is retained."""
        mock_smb.return_value = MagicMock()
        preflight_credential_check(
            domain="corp.local",
            username="admin",
            password="pass",
            hashes=None,
            kerberos=False,
            dc_ip=None,
            timeout=5,
            targets=["10.0.0.5"],
        )
        mock_smb.assert_called_once()
        assert mock_smb.call_args.kwargs["target"] == "10.0.0.5"
