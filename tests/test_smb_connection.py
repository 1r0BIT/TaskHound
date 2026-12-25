"""
Test suite for SMB connection functions.

Tests cover:
- _parse_hashes function
- smb_connect function
- smb_negotiate function
- smb_login function
"""

from unittest.mock import MagicMock, patch

from taskhound.smb.connection import (
    _dns_ptr_lookup,
    _parse_hashes,
    get_server_fqdn,
    smb_connect,
    smb_login,
    smb_negotiate,
)

# ============================================================================
# Test: _parse_hashes
# ============================================================================


class TestParseHashes:
    """Tests for _parse_hashes function"""

    def test_none_input(self):
        """Should return empty password and hashes for None"""
        pwd, lm, nt = _parse_hashes(None)
        assert pwd is None
        assert lm == ""
        assert nt == ""

    def test_empty_string_input(self):
        """Should return empty values for empty string"""
        pwd, lm, nt = _parse_hashes("")
        assert pwd is None
        assert lm == ""
        assert nt == ""

    def test_lm_nt_hash_format(self):
        """Should parse LM:NT format correctly when explicit hash"""
        pwd, lm, nt = _parse_hashes(
            "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
            is_hash=True,
        )
        assert pwd is None
        assert lm == "aad3b435b51404eeaad3b435b51404ee"
        assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_nt_hash_only_32_hex(self):
        """Should recognize 32-char hex as NT hash when explicit hash"""
        pwd, lm, nt = _parse_hashes("31d6cfe0d16ae931b73c59d7e0c089c0", is_hash=True)
        assert pwd is None
        assert lm == ""
        assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_cleartext_password(self):
        """Should treat non-hash strings as cleartext password"""
        pwd, lm, nt = _parse_hashes("MySecretP@ssw0rd!")
        assert pwd == "MySecretP@ssw0rd!"
        assert lm == ""
        assert nt == ""

    def test_empty_lm_with_nt_hash(self):
        """Should handle empty LM with NT hash when explicit hash"""
        pwd, lm, nt = _parse_hashes(":31d6cfe0d16ae931b73c59d7e0c089c0", is_hash=True)
        assert pwd is None
        assert lm == ""
        assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_password_with_colon_stays_cleartext(self):
        """Cleartext passwords containing colons must never be parsed as LM:NT"""
        pwd, lm, nt = _parse_hashes("P@ss:word")
        assert pwd == "P@ss:word"
        assert lm == ""
        assert nt == ""

        pwd, lm, nt = _parse_hashes("abc:def:ghi")
        assert pwd == "abc:def:ghi"
        assert lm == ""
        assert nt == ""

    def test_32_hex_password_stays_cleartext(self):
        """A 32-hex-char password must stay cleartext unless flagged as hash"""
        pwd, lm, nt = _parse_hashes("31d6cfe0d16ae931b73c59d7e0c089c0")
        assert pwd == "31d6cfe0d16ae931b73c59d7e0c089c0"
        assert lm == ""
        assert nt == ""

    def test_short_hex_as_password(self):
        """Should treat short hex strings as passwords"""
        pwd, lm, nt = _parse_hashes("abcdef12345")  # Not 32 chars
        assert pwd == "abcdef12345"
        assert lm == ""
        assert nt == ""

    def test_whitespace_trimmed(self):
        """Should trim whitespace from hashes"""
        pwd, lm, nt = _parse_hashes(
            " aad3b435b51404eeaad3b435b51404ee : 31d6cfe0d16ae931b73c59d7e0c089c0 ",
            is_hash=True,
        )
        assert pwd is None
        assert lm == "aad3b435b51404eeaad3b435b51404ee"
        assert nt == "31d6cfe0d16ae931b73c59d7e0c089c0"


# ============================================================================
# Test: smb_connect
# ============================================================================


class TestSmbConnect:
    """Tests for smb_connect function"""

    @patch('taskhound.smb.connection.SMBConnection')
    def test_basic_password_auth(self, mock_smb_class):
        """Should connect with basic password authentication"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        result = smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            password="password123"
        )

        assert result == mock_smb
        mock_smb.login.assert_called_once_with("admin", "password123", "EXAMPLE")

    @patch('taskhound.smb.connection.SMBConnection')
    def test_ntlm_hash_auth(self, mock_smb_class):
        """Should connect with NTLM hash authentication via explicit hashes"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        result = smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        )

        assert result == mock_smb
        mock_smb.login.assert_called_once_with(
            "admin", "", "EXAMPLE",
            lmhash="aad3b435b51404eeaad3b435b51404ee",
            nthash="31d6cfe0d16ae931b73c59d7e0c089c0"
        )

    @patch('taskhound.smb.connection.SMBConnection')
    def test_colon_password_stays_cleartext(self, mock_smb_class):
        """Cleartext password with a colon must be sent as password, not LM:NT"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            password="P@ss:word",
        )

        mock_smb.login.assert_called_once_with("admin", "P@ss:word", "EXAMPLE")

    @patch('taskhound.smb.connection.SMBConnection')
    def test_32_hex_password_stays_cleartext(self, mock_smb_class):
        """A 32-hex-char password must be sent as password, not an NT hash"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb
        hex_password = "31d6cfe0d16ae931b73c59d7e0c089c0"

        smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            password=hex_password,
        )

        mock_smb.login.assert_called_once_with("admin", hex_password, "EXAMPLE")

    @patch('taskhound.smb.connection.SMBConnection')
    def test_kerberos_auth(self, mock_smb_class):
        """Should connect with Kerberos authentication"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        result = smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            password="password123",
            kerberos=True,
            dc_ip="192.168.1.10"
        )

        assert result == mock_smb
        mock_smb.kerberosLogin.assert_called_once()
        call_kwargs = mock_smb.kerberosLogin.call_args[1]
        assert call_kwargs["user"] == "admin"
        assert call_kwargs["password"] == "password123"
        assert call_kwargs["domain"] == "EXAMPLE"
        assert call_kwargs["kdcHost"] == "192.168.1.10"

    @patch('taskhound.smb.connection.SMBConnection')
    def test_custom_timeout(self, mock_smb_class):
        """Should use custom timeout"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        smb_connect(
            target="192.168.1.1",
            domain="EXAMPLE",
            username="admin",
            password="pass",
            timeout=120
        )

        call_kwargs = mock_smb_class.call_args[1]
        assert call_kwargs["timeout"] == 120


# ============================================================================
# Test: smb_negotiate
# ============================================================================


class TestSmbNegotiate:
    """Tests for smb_negotiate function"""

    @patch('taskhound.smb.connection.SMBConnection')
    def test_creates_connection_without_auth(self, mock_smb_class):
        """Should create connection without authenticating"""
        mock_smb = MagicMock()
        mock_smb_class.return_value = mock_smb

        result = smb_negotiate("192.168.1.1", timeout=30)

        assert result == mock_smb
        mock_smb_class.assert_called_once_with(
            remoteName="192.168.1.1",
            remoteHost="192.168.1.1",
            sess_port=445,
            timeout=30
        )
        # Should NOT call login or kerberosLogin
        mock_smb.login.assert_not_called()
        mock_smb.kerberosLogin.assert_not_called()


# ============================================================================
# Test: smb_login
# ============================================================================


class TestSmbLogin:
    """Tests for smb_login function"""

    def test_password_auth(self):
        """Should authenticate with password"""
        mock_smb = MagicMock()

        smb_login(mock_smb, domain="EXAMPLE", username="admin", password="pass123")

        mock_smb.login.assert_called_once_with("admin", "pass123", "EXAMPLE")

    def test_hash_auth(self):
        """Should authenticate with explicit hashes"""
        mock_smb = MagicMock()

        smb_login(
            mock_smb,
            domain="EXAMPLE",
            username="admin",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
        )

        mock_smb.login.assert_called_once_with(
            "admin", "", "EXAMPLE",
            lmhash="aad3b435b51404eeaad3b435b51404ee",
            nthash="31d6cfe0d16ae931b73c59d7e0c089c0"
        )

    def test_colon_password_stays_cleartext(self):
        """Cleartext password with a colon must not be treated as LM:NT hash"""
        mock_smb = MagicMock()

        smb_login(mock_smb, domain="EXAMPLE", username="admin", password="P@ss:word")

        mock_smb.login.assert_called_once_with("admin", "P@ss:word", "EXAMPLE")

    def test_32_hex_password_stays_cleartext(self):
        """A 32-hex-char password must not be treated as an NT hash"""
        mock_smb = MagicMock()
        hex_password = "31d6cfe0d16ae931b73c59d7e0c089c0"

        smb_login(mock_smb, domain="EXAMPLE", username="admin", password=hex_password)

        mock_smb.login.assert_called_once_with("admin", hex_password, "EXAMPLE")

    def test_hashes_take_precedence_over_password(self):
        """Explicit hashes are used even when a password is also supplied"""
        mock_smb = MagicMock()

        smb_login(
            mock_smb,
            domain="EXAMPLE",
            username="admin",
            password="ignored",
            hashes="31d6cfe0d16ae931b73c59d7e0c089c0",
        )

        mock_smb.login.assert_called_once_with(
            "admin", "", "EXAMPLE",
            lmhash="",
            nthash="31d6cfe0d16ae931b73c59d7e0c089c0",
        )

    def test_kerberos_auth(self):
        """Should authenticate with Kerberos"""
        mock_smb = MagicMock()

        smb_login(
            mock_smb,
            domain="EXAMPLE",
            username="admin",
            password="pass123",
            kerberos=True,
            dc_ip="192.168.1.10"
        )

        mock_smb.kerberosLogin.assert_called_once()
        call_kwargs = mock_smb.kerberosLogin.call_args[1]
        assert call_kwargs["user"] == "admin"
        assert call_kwargs["kdcHost"] == "192.168.1.10"


# ============================================================================
# Test: _dns_ptr_lookup / get_server_fqdn
# ============================================================================


class TestDnsPtrLookup:
    """Tests for DNS PTR lookup failure handling"""

    @patch('taskhound.smb.connection.socket.getfqdn')
    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_nxdomain_falls_back_to_system_dns(
        self, mock_resolver_class, mock_from_address, mock_getfqdn
    ):
        """Should swallow NXDOMAIN and fall through to system DNS."""
        import dns.resolver

        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"
        mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
        mock_getfqdn.return_value = "host.corp.local"

        result = _dns_ptr_lookup("192.168.1.1", nameserver="192.168.1.10")

        assert result == "host.corp.local"

    @patch('taskhound.smb.connection.socket.getfqdn')
    @patch('taskhound.smb.connection.socket.gethostbyaddr')
    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_lifetime_timeout_returns_none_when_all_fail(
        self, mock_resolver_class, mock_from_address, mock_gethostbyaddr, mock_getfqdn
    ):
        """Should swallow dnspython LifetimeTimeout and return None if system DNS fails."""
        import dns.resolver

        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"
        mock_resolver.resolve.side_effect = dns.resolver.LifetimeTimeout(timeout=3, errors=[])
        mock_getfqdn.return_value = "192.168.1.1"
        mock_gethostbyaddr.side_effect = OSError("no PTR")

        result = _dns_ptr_lookup("192.168.1.1", nameserver="192.168.1.10")

        assert result is None

    @patch('taskhound.smb.connection._dns_ptr_lookup')
    def test_get_server_fqdn_uses_system_dns_after_dc_ptr_failure(self, mock_ptr):
        """Should fall back to system DNS when DC PTR lookup fails."""
        mock_smb = MagicMock()
        mock_smb.getServerDNSHostName.return_value = ""
        mock_smb.getServerName.return_value = ""
        mock_smb.getServerDNSDomainName.return_value = ""
        mock_ptr.side_effect = [None, "host.corp.local"]

        result = get_server_fqdn(mock_smb, target_ip="192.168.1.1", dc_ip="192.168.1.10")

        assert result == "host.corp.local"
        assert mock_ptr.call_count == 2
        assert mock_ptr.call_args_list[0].kwargs["nameserver"] == "192.168.1.10"
        assert mock_ptr.call_args_list[1].kwargs["nameserver"] is None


# ============================================================================
# ============================================================================


