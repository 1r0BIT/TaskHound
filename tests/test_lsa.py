# Tests for LSA secret extraction.

from unittest.mock import MagicMock, patch

from taskhound.lsa.extractor import (
    GMSACredential,
    LSAExtractionResult,
    ServiceCredential,
    _parse_gmsa_ntlm_from_lsa,
    extract_lsa_secrets,
)
from taskhound.models.service import ServiceRow


class TestServiceCredential:
    def test_dataclass(self):
        cred = ServiceCredential(
            service_name="MSSQLSERVER",
            account="CORP\\sqladmin",
            password="P@ssw0rd!",
            lsa_secret_name="_SC_MSSQLSERVER",
        )
        assert cred.service_name == "MSSQLSERVER"
        assert cred.account == "CORP\\sqladmin"
        assert cred.password == "P@ssw0rd!"


class TestLSAExtractionResult:
    def test_defaults(self):
        result = LSAExtractionResult()
        assert result.service_credentials == []
        assert result.dpapi_userkey is None
        assert result.dpapi_machinekey is None


class TestExtractLsaSecrets:
    @patch("impacket.examples.regsecrets.LSASecrets")
    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_basic_extraction(self, mock_remote_cls, mock_lsa_cls):
        """Test extraction via regsecrets (registry-only)."""
        smb = MagicMock()

        mock_remote = MagicMock()
        mock_remote_cls.return_value = mock_remote
        mock_remote.getBootKey.return_value = b"\x00" * 16

        mock_lsa = MagicMock()
        captured_callback = None

        def capture_init(*args, **kwargs):
            nonlocal captured_callback
            captured_callback = kwargs.get("perSecretCallback")
            return mock_lsa

        mock_lsa_cls.side_effect = capture_init

        def fake_dump():
            if captured_callback:
                # Service credential
                captured_callback("LSA", "CORP\\sqladmin:P@ssw0rd!")
                # DPAPI system key
                captured_callback("LSA", "dpapi_machinekey:0xaabbcc\ndpapi_userkey:0xddeeff")

        mock_lsa.dumpSecrets.side_effect = fake_dump

        result = extract_lsa_secrets(smb, "dc01.corp.local")

        # Verify registry-only lifecycle (no saveSECURITY)
        mock_remote.enableRegistry.assert_called_once()
        mock_remote.getBootKey.assert_called_once()
        mock_remote.finish.assert_called_once()
        # LSASecrets has no finish() API; never call it
        mock_lsa.finish.assert_not_called()

        # Service credentials captured
        assert len(result.service_credentials) >= 1
        assert result.service_credentials[0].password == "P@ssw0rd!"

        # DPAPI keys captured
        assert result.dpapi_userkey == "0xddeeff"
        assert result.dpapi_machinekey == "0xaabbcc"

    @patch("impacket.examples.regsecrets.LSASecrets")
    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_dpapi_key_only(self, mock_remote_cls, mock_lsa_cls):
        """Test extraction when only DPAPI key is available (no service creds)."""
        smb = MagicMock()
        mock_remote = MagicMock()
        mock_remote_cls.return_value = mock_remote
        mock_remote.getBootKey.return_value = b"\x00" * 16

        mock_lsa = MagicMock()
        captured_callback = None

        def capture_init(*args, **kwargs):
            nonlocal captured_callback
            captured_callback = kwargs.get("perSecretCallback")
            return mock_lsa

        mock_lsa_cls.side_effect = capture_init

        def fake_dump():
            if captured_callback:
                captured_callback("LSA", "dpapi_machinekey:0x1234\ndpapi_userkey:0x5678")

        mock_lsa.dumpSecrets.side_effect = fake_dump

        result = extract_lsa_secrets(smb, "host1")

        assert result.dpapi_userkey == "0x5678"
        assert result.service_credentials == []

    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_handles_failure_gracefully(self, mock_remote_cls):
        """Test that extraction failure returns empty result."""
        smb = MagicMock()
        mock_remote_cls.return_value.enableRegistry.side_effect = Exception("Access denied")

        result = extract_lsa_secrets(smb, "host1")
        assert result.service_credentials == []
        assert result.dpapi_userkey is None

    @patch("impacket.examples.regsecrets.LSASecrets")
    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_service_matching_ignores_unknown_user_and_matches_once(self, mock_remote_cls, mock_lsa_cls):
        """(Unknown User) and one captured secret must not be attached to multiple services."""
        smb = MagicMock()
        mock_remote = MagicMock()
        mock_remote_cls.return_value = mock_remote
        mock_remote.getBootKey.return_value = b"\x00" * 16
        # Both services report the same account, but only one matching secret exists.
        mock_remote.getServiceAccount.side_effect = lambda name: "CORP\\websvc"

        mock_lsa = MagicMock()
        captured_callback = None

        def capture_init(*args, **kwargs):
            nonlocal captured_callback
            captured_callback = kwargs.get("perSecretCallback")
            return mock_lsa

        mock_lsa_cls.side_effect = capture_init

        def fake_dump():
            if captured_callback:
                captured_callback("LSA", "(Unknown User):UnknownPass!")
                captured_callback("LSA", "CORP\\websvc:WebPass!")

        mock_lsa.dumpSecrets.side_effect = fake_dump

        result = extract_lsa_secrets(smb, "host1", service_names={"svcA", "svcB"})

        matched = [cred for cred in result.service_credentials if cred.service_name]
        assert len(matched) == 1
        assert matched[0].service_name == "svcA"
        assert matched[0].account == "CORP\\websvc"
        assert matched[0].password == "WebPass!"
        assert all(cred.password != "UnknownPass!" for cred in matched)

    @patch("impacket.examples.regsecrets.LSASecrets")
    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_unknown_user_never_matches_a_service(self, mock_remote_cls, mock_lsa_cls):
        """A service reporting (Unknown User) must not consume an unknown credential."""
        smb = MagicMock()
        mock_remote = MagicMock()
        mock_remote_cls.return_value = mock_remote
        mock_remote.getBootKey.return_value = b"\x00" * 16
        mock_remote.getServiceAccount.return_value = "(Unknown User)"

        mock_lsa = MagicMock()
        captured_callback = None

        def capture_init(*args, **kwargs):
            nonlocal captured_callback
            captured_callback = kwargs.get("perSecretCallback")
            return mock_lsa

        mock_lsa_cls.side_effect = capture_init

        def fake_dump():
            if captured_callback:
                captured_callback("LSA", "(Unknown User):UnknownPass!")

        mock_lsa.dumpSecrets.side_effect = fake_dump

        result = extract_lsa_secrets(smb, "host1", service_names={"svcA"})

        assert all(cred.service_name == "" for cred in result.service_credentials)

    @patch("impacket.examples.regsecrets.LSASecrets")
    @patch("impacket.examples.regsecrets.RemoteOperations")
    def test_cleanup_on_error(self, mock_remote_cls, mock_lsa_cls):
        """Verify cleanup happens even on extraction error."""
        smb = MagicMock()
        mock_remote = MagicMock()
        mock_remote_cls.return_value = mock_remote
        mock_remote.getBootKey.side_effect = Exception("boot key failed")

        extract_lsa_secrets(smb, "host1")

        mock_remote.finish.assert_called_once()


class TestMapLsaCredsToServiceRows:
    def test_maps_by_service_name(self):
        from taskhound.engine.helpers import _map_lsa_creds_to_service_rows

        rows = [
            ServiceRow(host="dc01", service_name="MSSQLSERVER", start_name="CORP\\sqladmin"),
        ]
        creds = [
            ServiceCredential(service_name="MSSQLSERVER", account="CORP\\sqladmin",
                              password="Secret123!", lsa_secret_name="_SC_MSSQLSERVER"),
        ]

        _map_lsa_creds_to_service_rows(rows, creds, "dc01")
        assert rows[0].decrypted_password == "Secret123!"

    def test_maps_by_account_fallback(self):
        from taskhound.engine.helpers import _map_lsa_creds_to_service_rows

        rows = [
            ServiceRow(host="dc01", service_name="WebApp", start_name="CORP\\websvc"),
        ]
        creds = [
            ServiceCredential(service_name="", account="CORP\\websvc",
                              password="WebPass!", lsa_secret_name=""),
        ]

        _map_lsa_creds_to_service_rows(rows, creds, "dc01")
        assert rows[0].decrypted_password == "WebPass!"

    def test_skips_gmsa(self):
        from taskhound.engine.helpers import _map_lsa_creds_to_service_rows

        rows = [
            ServiceRow(host="dc01", service_name="Svc1", start_name="CORP\\gmsa$", is_gmsa=True),
        ]
        creds = [
            ServiceCredential(service_name="Svc1", account="CORP\\gmsa$",
                              password="ShouldNotMatch", lsa_secret_name=""),
        ]

        _map_lsa_creds_to_service_rows(rows, creds, "dc01")
        assert rows[0].decrypted_password is None

    def test_maps_credentials_to_rows(self):
        from taskhound.engine.helpers import _map_lsa_creds_to_service_rows

        rows = [
            ServiceRow(host="dc01", service_name="MSSQLSERVER", start_name="CORP\\sqladmin"),
            ServiceRow(host="dc01", service_name="AppPool", start_name="CORP\\webapp"),
        ]

        mock_creds = [
            ServiceCredential(
                service_name="MSSQLSERVER",
                account="CORP\\sqladmin",
                password="Secret123!",
                lsa_secret_name="_SC_MSSQLSERVER",
            ),
        ]

        _map_lsa_creds_to_service_rows(rows, mock_creds, "dc01")

        assert rows[0].decrypted_password == "Secret123!"
        assert rows[1].decrypted_password is None


class TestGMSAParsing:
    """Tests for gMSA credential extraction from LSA secrets."""

    def test_gmsa_credential_dataclass(self):
        cred = GMSACredential(gmsa_id="abc123", ntlm_hash="deadbeef" * 4)
        assert cred.gmsa_id == "abc123"
        assert cred.ntlm_hash == "deadbeef" * 4

    def test_parse_gmsa_ntlm_from_lsa(self):
        """Test parsing a real-format _SC_GMSA_ secret string."""
        # Build a minimal managed password blob
        import struct

        # MSDS_MANAGEDPASSWORD_BLOB: Version(2) + Reserved(2) + Length(4) +
        # CurrentPasswordOffset(2) + PreviousPasswordOffset(2) +
        # QueryPasswordIntervalOffset(2) + UnchangedPasswordIntervalOffset(2)
        # = 16 bytes header
        password_bytes = "TestPassword".encode("utf-16-le") + b"\x00\x00"
        header = struct.pack("<HHLHHHH",
            1,  # Version
            0,  # Reserved
            16 + len(password_bytes),  # Length
            16,  # CurrentPasswordOffset (right after header)
            0,   # PreviousPasswordOffset (none)
            16 + len(password_bytes),  # QueryPasswordIntervalOffset
            16 + len(password_bytes),  # UnchangedPasswordIntervalOffset
        )
        blob_hex = (header + password_bytes).hex()

        # Construct the secret string as regsecrets would produce it
        gmsa_id = "abc123def456"
        secret_str = f"_SC_GMSA_{{84A78B8C-56EE-465b-8496-FFB35A1B52A7}}_{gmsa_id}:{blob_hex}"

        result = _parse_gmsa_ntlm_from_lsa(secret_str)

        assert result is not None
        parsed_id, ntlm_hash = result
        assert parsed_id == gmsa_id
        assert len(ntlm_hash) == 32  # MD4 hex digest

    def test_parse_gmsa_invalid_data(self):
        """Test that invalid data returns None instead of crashing."""
        assert _parse_gmsa_ntlm_from_lsa("not_a_gmsa_secret") is None
        assert _parse_gmsa_ntlm_from_lsa("") is None

    def test_extract_captures_gmsa(self):
        """Test that extract_lsa_secrets captures _SC_GMSA_ entries."""
        import struct

        password_bytes = "gMSApass".encode("utf-16-le") + b"\x00\x00"
        header = struct.pack("<HHLHHHH", 1, 0, 16 + len(password_bytes),
                             16, 0, 16 + len(password_bytes), 16 + len(password_bytes))
        blob_hex = (header + password_bytes).hex()
        gmsa_secret = f"_SC_GMSA_{{84A78B8C-56EE-465b-8496-FFB35A1B52A7}}_abcdef123456:{blob_hex}"

        with patch("impacket.examples.regsecrets.LSASecrets") as mock_lsa_cls, \
             patch("impacket.examples.regsecrets.RemoteOperations") as mock_remote_cls:

            mock_remote = MagicMock()
            mock_remote_cls.return_value = mock_remote
            mock_remote.getBootKey.return_value = b"\x00" * 16

            mock_lsa = MagicMock()
            captured_callback = None

            def capture_init(*args, **kwargs):
                nonlocal captured_callback
                captured_callback = kwargs.get("perSecretCallback")
                return mock_lsa

            mock_lsa_cls.side_effect = capture_init

            def fake_dump():
                if captured_callback:
                    captured_callback("LSA", gmsa_secret)
                    captured_callback("LSA", "dpapi_machinekey:0xaa\ndpapi_userkey:0xbb")

            mock_lsa.dumpSecrets.side_effect = fake_dump

            result = extract_lsa_secrets(MagicMock(), "dc01")

            assert len(result.gmsa_credentials) == 1
            assert result.gmsa_credentials[0].gmsa_id == "abcdef123456"
            assert len(result.gmsa_credentials[0].ntlm_hash) == 32


class TestGMSAMapping:
    """Tests for mapping gMSA NTLM hashes to service rows."""

    def test_maps_gmsa_by_hmac(self):
        from taskhound.engine.helpers import _compute_gmsa_hmac, _map_lsa_creds_to_service_rows

        # Compute the expected HMAC for LUDUS\gMSA-Tifa$
        # Uses NetBIOS name (LUDUS) from the start_name prefix, strips $
        expected_hmac = _compute_gmsa_hmac("LUDUS", "gMSA-Tifa$")
        assert expected_hmac is not None

        rows = [
            ServiceRow(host="dc01", service_name="TifaSvc", start_name="LUDUS\\gMSA-Tifa$", is_gmsa=True),
        ]
        gmsa_creds = [
            GMSACredential(gmsa_id=expected_hmac, ntlm_hash="deadbeef" * 4),
        ]

        _map_lsa_creds_to_service_rows(rows, [], "dc01",
                                        gmsa_credentials=gmsa_creds,
                                        domain="ludus.domain")

        assert rows[0].decrypted_password == f"NTLM:{'deadbeef' * 4}"

    def test_hmac_matches_known_value(self):
        """Verify our HMAC computation matches nxc's output for a known account."""
        from taskhound.engine.helpers import _compute_gmsa_hmac

        # From live lab: LUDUS + gMSA-Tifa -> this known hash
        expected = "1bc0b09c794a9574b184228a061ad2940bc7615dab36baae33b8899902538539"
        result = _compute_gmsa_hmac("LUDUS", "gMSA-Tifa$")
        assert result == expected

    def test_no_match_without_domain(self):
        from taskhound.engine.helpers import _map_lsa_creds_to_service_rows

        rows = [
            ServiceRow(host="dc01", service_name="Svc1", start_name="CORP\\gmsa$", is_gmsa=True),
        ]
        gmsa_creds = [GMSACredential(gmsa_id="abc", ntlm_hash="def")]

        # Without domain, gMSA matching can't compute HMAC
        _map_lsa_creds_to_service_rows(rows, [], "dc01",
                                        gmsa_credentials=gmsa_creds,
                                        domain=None)

        assert rows[0].decrypted_password is None
