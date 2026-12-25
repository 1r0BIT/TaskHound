"""
Test suite for LDAP utility functions.

Tests cover:
- parse_ntlm_hashes function
- resolve_dc_hostname function
- get_ldap_connection function
"""

import socket
from unittest.mock import MagicMock, patch

import pytest

from taskhound.utils.ldap import (
    LDAPConnectionError,
    clear_ldap_connection_cache,
    get_global_catalog_connection,
    get_ldap_connection,
    invalidate_ldap_connections,
    parse_ntlm_hashes,
    resolve_dc_hostname,
)


@pytest.fixture(autouse=True)
def _isolate_ldap_connection_cache():
    """Prevent thread-local connection cache from leaking between tests."""
    clear_ldap_connection_cache()
    yield
    clear_ldap_connection_cache()


# ============================================================================
# Test: parse_ntlm_hashes
# ============================================================================


class TestParseNtlmHashes:
    """Tests for parse_ntlm_hashes function"""

    def test_none_input(self):
        """Should return empty strings for None input"""
        lmhash, nthash = parse_ntlm_hashes(None)
        assert lmhash == ""
        assert nthash == ""

    def test_empty_string_input(self):
        """Should return empty strings for empty string"""
        lmhash, nthash = parse_ntlm_hashes("")
        assert lmhash == ""
        assert nthash == ""

    def test_nt_hash_only(self):
        """Should parse NT hash when no colon"""
        lmhash, nthash = parse_ntlm_hashes("aad3b435b51404eeaad3b435b51404ee")
        assert lmhash == ""
        assert nthash == "aad3b435b51404eeaad3b435b51404ee"

    def test_lm_nt_hash_format(self):
        """Should parse LM:NT format correctly"""
        lmhash, nthash = parse_ntlm_hashes(
            "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        )
        assert lmhash == "aad3b435b51404eeaad3b435b51404ee"
        assert nthash == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_empty_lm_with_nt_hash(self):
        """Should handle empty LM hash with colon prefix"""
        lmhash, nthash = parse_ntlm_hashes(":31d6cfe0d16ae931b73c59d7e0c089c0")
        assert lmhash == ""
        assert nthash == "31d6cfe0d16ae931b73c59d7e0c089c0"


# ============================================================================
# Test: resolve_dc_hostname
# ============================================================================


class TestResolveDcHostname:
    """Tests for resolve_dc_hostname function"""

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_socket_reverse_dns_success(self, mock_gethostbyaddr):
        """Should use socket reverse DNS lookup when dnspython unavailable"""
        mock_gethostbyaddr.return_value = ("dc01.example.com", [], [])

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result == "dc01.example.com"

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_socket_returns_domain_name_tries_fqdn(self, mock_gethostbyaddr):
        """Should skip result if it matches domain name"""
        mock_gethostbyaddr.return_value = ("example.com", [], [])

        with patch('taskhound.utils.ldap.socket.getfqdn') as mock_fqdn:
            mock_fqdn.return_value = "dc01.example.com"
            result = resolve_dc_hostname("192.168.1.1", "example.com")

            assert result == "dc01.example.com"

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_socket_herror_returns_none(self, mock_gethostbyaddr):
        """Should return None when socket.herror occurs"""
        mock_gethostbyaddr.side_effect = socket.herror("Reverse lookup failed")

        with patch('taskhound.utils.ldap.socket.getfqdn') as mock_fqdn:
            mock_fqdn.return_value = "192.168.1.1"  # Returns IP, not hostname
            result = resolve_dc_hostname("192.168.1.1", "example.com")

            assert result is None

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_all_methods_fail_returns_none(self, mock_gethostbyaddr):
        """Should return None when all methods fail"""
        mock_gethostbyaddr.side_effect = socket.herror()

        with patch('taskhound.utils.ldap.socket.getfqdn') as mock_fqdn:
            mock_fqdn.side_effect = OSError("FQDN lookup failed")
            result = resolve_dc_hostname("192.168.1.1", "example.com")

            assert result is None

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.getfqdn')
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_getfqdn_fallback_success(self, mock_gethostbyaddr, mock_getfqdn):
        """Should use getfqdn as fallback when reverse DNS fails"""
        mock_gethostbyaddr.side_effect = socket.herror()
        mock_getfqdn.return_value = "dc02.example.com"

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result == "dc02.example.com"

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    @patch('taskhound.utils.ldap.socket.getfqdn')
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    def test_getfqdn_returns_ip_no_hostname(self, mock_gethostbyaddr, mock_getfqdn):
        """Should return None when getfqdn just returns the IP"""
        mock_gethostbyaddr.side_effect = socket.herror()
        mock_getfqdn.return_value = "192.168.1.1"  # Returns same IP

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result is None

    @patch.dict('sys.modules', {'dns.resolver': None, 'dns.reversename': None})
    def test_use_tcp_parameter_accepted(self):
        """Should accept use_tcp parameter without error"""
        # Just verify the function accepts the parameter (actual DNS lookup will fail/be mocked)
        with patch('taskhound.utils.ldap.socket.gethostbyaddr') as mock_gethostbyaddr:
            mock_gethostbyaddr.return_value = ("dc01.example.com", [], [])
            result = resolve_dc_hostname("192.168.1.1", "example.com", use_tcp=True)
            assert result == "dc01.example.com"

    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_use_tcp_passes_to_resolver(self, mock_resolver_class, mock_from_address):
        """Should pass tcp=True to resolver.resolve() when use_tcp=True"""
        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"

        mock_answer = MagicMock()
        mock_answer.__str__ = MagicMock(return_value="dc01.example.com.")
        mock_resolver.resolve.return_value = [mock_answer]

        result = resolve_dc_hostname("192.168.1.1", "example.com", use_tcp=True)

        # Verify resolve was called with tcp=True
        mock_resolver.resolve.assert_called_once()
        call_args = mock_resolver.resolve.call_args
        assert call_args[1].get('tcp') is True
        assert result == "dc01.example.com"

    @patch('taskhound.utils.ldap.socket.getfqdn')
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    @patch('dns.resolver.Resolver')
    def test_hostname_dc_returns_unchanged_without_dns(
        self, mock_resolver_class, mock_gethostbyaddr, mock_getfqdn
    ):
        """Should treat a non-IPv4 --dc value as an already usable hostname."""
        result = resolve_dc_hostname("dc01.corp.local", "corp.local")

        assert result == "dc01.corp.local"
        mock_resolver_class.assert_not_called()
        mock_gethostbyaddr.assert_not_called()
        mock_getfqdn.assert_not_called()

    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_nxdomain_falls_back_to_socket(
        self, mock_resolver_class, mock_from_address, mock_gethostbyaddr
    ):
        """Should fall back when dnspython PTR lookup raises NXDOMAIN."""
        import dns.resolver

        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"
        mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
        mock_gethostbyaddr.return_value = ("dc01.example.com", [], [])

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result == "dc01.example.com"

    @patch('taskhound.utils.ldap.socket.getfqdn')
    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_lifetime_timeout_returns_none_when_all_fail(
        self, mock_resolver_class, mock_from_address, mock_gethostbyaddr, mock_getfqdn
    ):
        """Should swallow dnspython LifetimeTimeout and return None if no fallback works."""
        import dns.resolver

        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"
        mock_resolver.resolve.side_effect = dns.resolver.LifetimeTimeout(timeout=3, errors=[])
        mock_gethostbyaddr.side_effect = socket.herror()
        mock_getfqdn.return_value = "192.168.1.1"

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result is None

    @patch('taskhound.utils.ldap.socket.gethostbyaddr')
    @patch('dns.reversename.from_address')
    @patch('dns.resolver.Resolver')
    def test_value_error_falls_back_to_socket(
        self, mock_resolver_class, mock_from_address, mock_gethostbyaddr
    ):
        """Should catch ValueError from dnspython and fall back to system DNS."""
        mock_resolver = MagicMock()
        mock_resolver_class.return_value = mock_resolver
        mock_from_address.return_value = "1.1.168.192.in-addr.arpa"
        mock_resolver.resolve.side_effect = ValueError("Invalid nameserver")
        mock_gethostbyaddr.return_value = ("dc01.example.com", [], [])

        result = resolve_dc_hostname("192.168.1.1", "example.com")

        assert result == "dc01.example.com"


# ============================================================================
# Test: get_ldap_connection
# ============================================================================


class TestGetLdapConnection:
    """Tests for get_ldap_connection function"""

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_ldaps_connection_success(self, mock_ldap_class):
        """Should connect via LDAPS successfully"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        result = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="password123"
        )

        assert result == mock_conn
        mock_conn.login.assert_called_once()
        call_kwargs = mock_conn.login.call_args[1]
        assert call_kwargs["user"] == "admin"
        assert call_kwargs["password"] == "password123"
        assert call_kwargs["domain"] == "example.com"

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_ldaps_fails_falls_back_to_ldap(self, mock_ldap_class):
        """Should fallback to LDAP if LDAPS fails"""
        mock_conn = MagicMock()
        call_count = 0

        def ldap_side_effect(url, **kwargs):
            nonlocal call_count
            call_count += 1
            if "ldaps" in url:
                raise Exception("SSL certificate error")
            return mock_conn

        mock_ldap_class.side_effect = ldap_side_effect

        result = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass"
        )

        assert result == mock_conn
        assert call_count == 2

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_both_protocols_fail_raises_error(self, mock_ldap_class):
        """Should raise LDAPConnectionError when both protocols fail"""
        mock_ldap_class.side_effect = Exception("Connection refused")

        with pytest.raises(LDAPConnectionError) as exc_info:
            get_ldap_connection(
                dc_ip="192.168.1.1",
                domain="example.com",
                username="admin",
                password="pass"
            )

        assert "Connection refused" in str(exc_info.value)

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_ntlm_hash_authentication(self, mock_ldap_class):
        """Should authenticate with NTLM hashes"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        result = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        )

        assert result == mock_conn
        call_kwargs = mock_conn.login.call_args[1]
        assert call_kwargs["lmhash"] == "aad3b435b51404eeaad3b435b51404ee"
        assert call_kwargs["nthash"] == "31d6cfe0d16ae931b73c59d7e0c089c0"

    @patch('taskhound.utils.ldap.resolve_dc_hostname')
    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_kerberos_authentication(self, mock_ldap_class, mock_resolve):
        """Should use Kerberos authentication when specified"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn
        mock_resolve.return_value = "dc01.example.com"

        result = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            kerberos=True
        )

        assert result == mock_conn
        mock_conn.kerberosLogin.assert_called_once()
        call_kwargs = mock_conn.kerberosLogin.call_args[1]
        assert call_kwargs["user"] == "admin"
        assert call_kwargs["domain"] == "example.com"

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_kerberos_with_explicit_dc_host(self, mock_ldap_class):
        """Should use provided dc_host for Kerberos SPN"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        result = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            kerberos=True,
            dc_host="dc01.example.com"
        )

        assert result == mock_conn
        mock_conn.kerberosLogin.assert_called_once()
        # Check that URL contains the hostname
        call_args = mock_ldap_class.call_args
        assert "dc01.example.com" in call_args[0][0]

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_base_dn_constructed_from_domain(self, mock_ldap_class):
        """Should construct correct base DN from domain"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="sub.example.com",
            username="admin",
            password="pass"
        )

        call_kwargs = mock_ldap_class.call_args[1]
        assert call_kwargs["baseDN"] == "DC=sub,DC=example,DC=com"

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_stronger_auth_required_error(self, mock_ldap_class):
        """Should handle strongerAuthRequired error"""
        mock_conn = MagicMock()

        def ldap_side_effect(url, **kwargs):
            if "ldaps" in url:
                raise Exception("SSL error")
            mock_conn.login.side_effect = Exception("strongerAuthRequired")
            return mock_conn

        mock_ldap_class.side_effect = ldap_side_effect

        with pytest.raises(LDAPConnectionError):
            get_ldap_connection(
                dc_ip="192.168.1.1",
                domain="example.com",
                username="admin",
                password="pass"
            )

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_no_password_uses_empty_string(self, mock_ldap_class):
        """Should use empty string when password is None"""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password=None
        )

        call_kwargs = mock_conn.login.call_args[1]
        assert call_kwargs["password"] == ""

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_reuses_connection_for_same_credentials(self, mock_ldap_class):
        """Repeated lookups with the same credentials should bind once."""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        first = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )
        second = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )

        assert first is second is mock_conn
        assert mock_ldap_class.call_count == 1
        mock_conn.login.assert_called_once()

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_default_does_not_share_closable_connection(self, mock_ldap_class):
        """Callers owning/closing a connection (e.g. LAPS) must get fresh ones."""
        first_conn = MagicMock()
        second_conn = MagicMock()
        mock_ldap_class.side_effect = [first_conn, second_conn]

        first = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
        )
        first.close()
        second = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
        )

        assert first is first_conn
        assert second is second_conn
        assert mock_ldap_class.call_count == 2

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_does_not_reuse_connection_for_different_credentials(self, mock_ldap_class):
        """Different credentials must get distinct LDAP binds."""
        mock_ldap_class.side_effect = [MagicMock(), MagicMock()]

        first = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )
        second = get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="other",
            use_cache=True,
        )

        assert first is not second
        assert mock_ldap_class.call_count == 2

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_invalidate_removes_cached_connection(self, mock_ldap_class):
        """Invalidation forces the next lookup to create a fresh connection."""
        mock_ldap_class.return_value = MagicMock()

        get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )
        invalidate_ldap_connections("ldap")
        get_ldap_connection(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )

        assert mock_ldap_class.call_count == 2

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_global_catalog_connection_is_cached(self, mock_ldap_class):
        """Global Catalog connections should be reused for the same credentials."""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        first = get_global_catalog_connection(
            gc_server="192.168.1.2",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )
        second = get_global_catalog_connection(
            gc_server="192.168.1.2",
            domain="example.com",
            username="admin",
            password="pass",
            use_cache=True,
        )

        assert first is second is mock_conn
        assert mock_ldap_class.call_count == 1


# ============================================================================
# Test: get_global_catalog_connection
# ============================================================================


class TestGetGlobalCatalogConnection:
    """Tests for get_global_catalog_connection auth and error parity."""

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_ntlm_hash_authentication(self, mock_ldap_class):
        """Should authenticate to GC with NTLM hashes over GC-SSL."""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn

        result = get_global_catalog_connection(
            gc_server="192.168.1.2",
            domain="example.com",
            username="admin",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
        )

        assert result == mock_conn
        mock_conn.login.assert_called_once()
        call_kwargs = mock_conn.login.call_args[1]
        assert call_kwargs["user"] == "admin"
        assert call_kwargs["lmhash"] == "aad3b435b51404eeaad3b435b51404ee"
        assert call_kwargs["nthash"] == "31d6cfe0d16ae931b73c59d7e0c089c0"
        assert mock_ldap_class.call_args[0][0] == "ldaps://192.168.1.2:3269"

    @patch('taskhound.utils.ldap.resolve_dc_hostname')
    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_kerberos_authentication_uses_hostname_and_port(self, mock_ldap_class, mock_resolve):
        """GC Kerberos URLs should include the hostname and GC port."""
        mock_conn = MagicMock()
        mock_ldap_class.return_value = mock_conn
        mock_resolve.return_value = "gc01.example.com"

        result = get_global_catalog_connection(
            gc_server="192.168.1.2",
            domain="example.com",
            username="admin",
            password="pass",
            kerberos=True,
        )

        assert result == mock_conn
        mock_resolve.assert_called_once_with("192.168.1.2", "example.com", use_tcp=False)
        mock_conn.kerberosLogin.assert_called_once()
        call_kwargs = mock_conn.kerberosLogin.call_args[1]
        assert call_kwargs["kdcHost"] == "gc01.example.com"
        assert mock_ldap_class.call_args[0][0] == "ldaps://gc01.example.com:3269"

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_ldaps_fails_falls_back_to_plain_gc(self, mock_ldap_class):
        """Should fall back from GC-SSL to plain GC on SSL errors."""
        mock_conn = MagicMock()
        urls: list[str] = []

        def ldap_side_effect(url, **kwargs):
            urls.append(url)
            if "ldaps" in url:
                raise Exception("SSL certificate error")
            return mock_conn

        mock_ldap_class.side_effect = ldap_side_effect

        result = get_global_catalog_connection(
            gc_server="192.168.1.2",
            domain="example.com",
            username="admin",
            password="pass",
        )

        assert result == mock_conn
        assert urls == ["ldaps://192.168.1.2:3269", "ldap://192.168.1.2:3268"]

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_both_protocols_fail_raises_error(self, mock_ldap_class):
        """Should raise LDAPConnectionError with GC prefix when all attempts fail."""
        mock_ldap_class.side_effect = Exception("Connection refused")

        with pytest.raises(LDAPConnectionError) as exc_info:
            get_global_catalog_connection(
                gc_server="192.168.1.2",
                domain="example.com",
                username="admin",
                password="pass",
            )

        assert "Global Catalog connection failed" in str(exc_info.value)
        assert "Connection refused" in str(exc_info.value)
        assert mock_ldap_class.call_count == 2

    @patch('taskhound.utils.ldap.ldap_impacket.LDAPConnection')
    def test_stronger_auth_required_stops_retry(self, mock_ldap_class):
        """GC should not fall back to plain GC when TLS reports strongerAuthRequired."""
        mock_ldap_class.side_effect = Exception("strongerAuthRequired")

        with pytest.raises(LDAPConnectionError):
            get_global_catalog_connection(
                gc_server="192.168.1.2",
                domain="example.com",
                username="admin",
                password="pass",
            )

        assert mock_ldap_class.call_count == 1


# ============================================================================
# Test: enumerate_domain_computers_filtered
# ============================================================================


class TestEnumerateDomainComputersFiltered:
    """Tests for enumerate_domain_computers_filtered function"""

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_excludes_disabled_by_default(self, mock_get_conn):
        """Should exclude disabled accounts by default"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
        )

        # Verify the LDAP filter includes disabled exclusion
        call_args = mock_conn.search.call_args
        search_filter = call_args[1]["searchFilter"]
        # userAccountControl bit 2 = disabled
        assert "userAccountControl:1.2.840.113556.1.4.803:=2" in search_filter
        assert "!" in search_filter  # Negation for exclusion

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_includes_disabled_when_requested(self, mock_get_conn):
        """Should include disabled accounts when include_disabled=True"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            include_disabled=True,
        )

        call_args = mock_conn.search.call_args
        search_filter = call_args[1]["searchFilter"]
        # Should not have disabled exclusion
        assert ":=2)" not in search_filter or "(!" not in search_filter

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_excludes_dcs_by_default(self, mock_get_conn):
        """Should exclude Domain Controllers by default"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
        )

        call_args = mock_conn.search.call_args
        search_filter = call_args[1]["searchFilter"]
        # userAccountControl bit 8192 = SERVER_TRUST_ACCOUNT (DC)
        assert "8192" in search_filter

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_applies_custom_ldap_filter(self, mock_get_conn):
        """Should apply custom LDAP filter"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            ldap_filter="(operatingSystem=*Server*)",
        )

        call_args = mock_conn.search.call_args
        search_filter = call_args[1]["searchFilter"]
        assert "(operatingSystem=*Server*)" in search_filter

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_requests_pwdlastset_attribute(self, mock_get_conn):
        """Should request pwdLastSet attribute for stale filtering"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
        )

        call_args = mock_conn.search.call_args
        attributes = call_args[1]["attributes"]
        assert "pwdLastSet" in attributes

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_disables_stale_filter_with_zero_threshold(self, mock_get_conn):
        """Should disable stale filtering when threshold is 0"""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_get_conn.return_value = mock_conn
        mock_conn.search.return_value = []

        enumerate_domain_computers_filtered(
            dc_ip="192.168.1.1",
            domain="example.com",
            username="admin",
            password="pass",
            stale_threshold=0,  # Disable stale filtering
        )

        # Verify pwdLastSet is still requested (for consistency)
        call_args = mock_conn.search.call_args
        attributes = call_args[1]["attributes"]
        assert "pwdLastSet" in attributes

        # Just verify the function runs without error
        mock_conn.search.assert_called_once()

    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_forwards_nameserver_to_connection(self, mock_get_conn):
        """--nameserver should reach LDAP/DC discovery."""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_conn.search.return_value = []
        mock_get_conn.return_value = mock_conn

        enumerate_domain_computers_filtered(
            dc_ip=None,
            domain="example.com",
            username="admin",
            password="pass",
            nameserver="10.0.0.53",
        )

        assert mock_get_conn.call_args.kwargs["nameserver"] == "10.0.0.53"

    @patch('taskhound.utils.ldap.invalidate_ldap_connections')
    @patch('taskhound.utils.ldap.get_ldap_connection')
    def test_search_error_invalidates_cached_connection(self, mock_get_conn, mock_invalidate):
        """A transport error during search should drop the cached connection."""
        from taskhound.utils.ldap import enumerate_domain_computers_filtered

        mock_conn = MagicMock()
        mock_conn.search.side_effect = OSError("broken pipe")
        mock_get_conn.return_value = mock_conn

        with pytest.raises(LDAPConnectionError):
            enumerate_domain_computers_filtered(
                dc_ip="192.168.1.1",
                domain="example.com",
                username="admin",
                password="pass",
            )

        mock_invalidate.assert_called_once_with("ldap")
