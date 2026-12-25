import shutil
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

from taskhound.engine.online import _is_password_newer_than_last_run
from taskhound.resolver import (
    batch_get_user_attributes,
    prefetch_computer_sids,
    resolve_name_to_sid,
    resolve_sid,
    sid_to_binary,
)
from taskhound.utils.cache_manager import get_cache, init_cache
from taskhound.utils.ldap import clear_ldap_connection_cache


class _FakeLdapEntry:
    """Minimal SearchResultEntry stand-in exposing LDAP attributes."""

    def __init__(self, attributes):
        self._attributes = attributes

    def __getitem__(self, key):
        if key == "attributes":
            return self._attributes
        raise KeyError(key)


class TestSidCaching(unittest.TestCase):

    def setUp(self):
        # Create temp dir for cache
        self.test_dir = tempfile.mkdtemp()
        self.cache_path = Path(self.test_dir) / "test_cache.db"

        # Initialize cache
        init_cache(ttl_hours=1, enabled=True, cache_file=self.cache_path)
        self.cache = get_cache()

    def tearDown(self):
        if self.cache:
            self.cache.close()
        shutil.rmtree(self.test_dir)

    @patch("taskhound.resolver.sid_to_name.resolve_sid_from_bloodhound")
    @patch("taskhound.resolver.sid_to_name.resolve_sid_via_bloodhound_api")
    @patch("taskhound.resolver.sid_to_name.resolve_sid_via_smb")
    @patch("taskhound.resolver.sid_to_name.resolve_sid_via_ldap")
    def test_sid_fail_count_increment(self, mock_ldap, mock_smb, mock_bh_api, mock_bh_offline):
        # Mock all resolution methods to fail (return None)
        mock_bh_offline.return_value = None
        mock_bh_api.return_value = None
        mock_smb.return_value = None
        mock_ldap.return_value = None

        sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"

        # First attempt
        resolve_sid(sid, no_ldap=False, domain="test", username="user", password="pw")
        self.assertEqual(self.cache.get("sid_failures", sid), 1)

        # Second attempt
        resolve_sid(sid, no_ldap=False, domain="test", username="user", password="pw")
        self.assertEqual(self.cache.get("sid_failures", sid), 2)

        # Third attempt
        resolve_sid(sid, no_ldap=False, domain="test", username="user", password="pw")
        self.assertEqual(self.cache.get("sid_failures", sid), 3)

    @patch("taskhound.resolver.sid_to_name.resolve_sid_via_ldap")
    @patch("taskhound.resolver.sid_to_name.resolve_sid_from_bloodhound")
    def test_disabled_ldap_and_missing_auth_do_not_poison_failures(self, mock_bh_offline, mock_ldap):
        mock_bh_offline.return_value = None
        mock_ldap.return_value = None
        sid = "S-1-5-21-1111111111-2222222222-3333333333-1005"

        for _ in range(3):
            display, _ = resolve_sid(
                sid, no_ldap=True, domain="test.local", username="user", password="pw"
            )
            self.assertIn("LDAP disabled", display)

        self.assertIsNone(self.cache.get("sid_failures", sid))

        display, _ = resolve_sid(
            sid, no_ldap=False, domain="test.local", username="user"
        )
        self.assertIn("insufficient auth", display)
        self.assertIsNone(self.cache.get("sid_failures", sid))
        mock_ldap.assert_not_called()

        display, _ = resolve_sid(
            sid, no_ldap=False, domain="test.local", username="user", password="pw"
        )
        self.assertIn("could not resolve", display)
        mock_ldap.assert_called_once()
        self.assertEqual(self.cache.get("sid_failures", sid), 1)

    @patch("taskhound.resolver.sid_to_name.resolve_sid_from_bloodhound")
    def test_sid_skip_after_failures(self, mock_bh_offline):
        sid = "S-1-5-21-1111111111-2222222222-3333333333-1002"

        # Manually set fail count to 3
        self.cache.set("sid_failures", sid, 3)

        # Attempt resolution
        result, _ = resolve_sid(sid)

        # Should return Unresolvable immediately without calling resolvers
        self.assertIn("Unresolvable", result)
        mock_bh_offline.assert_not_called()

    @patch("taskhound.resolver.sid_to_name.resolve_sid_from_bloodhound")
    def test_sid_success_clears_failures(self, mock_bh_offline):
        sid = "S-1-5-21-1111111111-2222222222-3333333333-1003"

        # Manually set fail count to 2
        self.cache.set("sid_failures", sid, 2)

        # Mock success
        mock_bh_offline.return_value = "DOMAIN\\User"

        # Attempt resolution
        resolve_sid(sid, hv_loader=MagicMock())

        # Should have cached the success
        self.assertEqual(self.cache.get("sids", sid), "DOMAIN\\User")
        # Should have cleared failures
        self.assertIsNone(self.cache.get("sid_failures", sid))

class TestBatchUserAttributesCaching(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.cache_path = Path(self.test_dir) / "test_cache.db"
        init_cache(ttl_hours=1, enabled=True, cache_file=self.cache_path)
        self.cache = get_cache()

    def tearDown(self):
        if self.cache:
            self.cache.close()
        shutil.rmtree(self.test_dir)

    @patch("taskhound.resolver.backends.ldap.get_ldap_connection")
    def test_batch_get_user_attributes_returns_datetimes_on_miss_and_hit(self, mock_get_conn):
        filetime_pwd = 133400000000000000
        filetime_logon = 133500000000000000
        entry = _FakeLdapEntry([
            {"type": "sAMAccountName", "vals": ["alice"]},
            {"type": "pwdLastSet", "vals": [str(filetime_pwd)]},
            {"type": "lastLogon", "vals": [str(filetime_logon)]},
        ])
        mock_conn = MagicMock()
        mock_conn.search.return_value = [entry]
        mock_get_conn.return_value = mock_conn

        with patch(
            "taskhound.resolver.backends.ldap.ldapasn1_impacket.SearchResultEntry",
            _FakeLdapEntry,
        ):
            first = batch_get_user_attributes(
                ["CORP\\alice"], "corp.local", dc_ip="10.0.0.1", username="u", password="p"
            )
            second = batch_get_user_attributes(
                ["CORP\\alice"], "corp.local", dc_ip="10.0.0.1", username="u", password="p"
            )

        expected_pwd = datetime.fromtimestamp(
            (filetime_pwd - 116444736000000000) / 10000000, tz=UTC
        )
        expected_logon = datetime.fromtimestamp(
            (filetime_logon - 116444736000000000) / 10000000, tz=UTC
        )

        for result in (first, second):
            attrs = result["alice"]
            self.assertIsInstance(attrs["pwdLastSet"], datetime)
            self.assertIsInstance(attrs["lastLogon"], datetime)
            self.assertEqual(attrs["pwdLastSet"], expected_pwd)
            self.assertEqual(attrs["lastLogon"], expected_logon)
            self.assertEqual(attrs["pwdLastSet"].tzinfo, UTC)

        # Second call was served from cache; the datetimes remain usable.
        self.assertEqual(mock_get_conn.call_count, 1)
        self.assertTrue(
            _is_password_newer_than_last_run(
                second["alice"]["pwdLastSet"], datetime(2020, 1, 1)
            )
        )
        self.assertFalse(
            _is_password_newer_than_last_run(
                second["alice"]["pwdLastSet"], datetime(2025, 1, 1)
            )
        )

    def test_batch_get_user_attributes_decodes_legacy_cache_values(self):
        self.cache.set(
            "user_attrs",
            "bob",
            {"pwdLastSet": 1700000000.0, "lastLogon": "2024-01-02T03:04:05Z"},
        )
        self.cache.set(
            "user_attrs",
            "carol",
            {"pwdLastSet": 1700000000, "lastLogon": "2024-01-02T03:04:05"},
        )

        result = batch_get_user_attributes(["bob", "carol"], "corp.local")

        self.assertEqual(
            result["bob"]["pwdLastSet"], datetime.fromtimestamp(1700000000.0, tz=UTC)
        )
        self.assertEqual(result["bob"]["lastLogon"], datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC))
        self.assertEqual(result["carol"]["pwdLastSet"], datetime.fromtimestamp(1700000000, tz=UTC))
        self.assertEqual(result["carol"]["lastLogon"], datetime(2024, 1, 2, 3, 4, 5, tzinfo=UTC))


class TestPrefetchComputerSids(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.cache_path = Path(self.test_dir) / "test_cache.db"
        init_cache(ttl_hours=1, enabled=True, cache_file=self.cache_path)
        self.cache = get_cache()
        clear_ldap_connection_cache()

    def tearDown(self):
        if self.cache:
            self.cache.close()
        clear_ldap_connection_cache()
        shutil.rmtree(self.test_dir)

    @staticmethod
    def _ldap_entry(name: str, sid: str) -> _FakeLdapEntry:
        return _FakeLdapEntry([
            {"type": "cn", "vals": [name]},
            {"type": "sAMAccountName", "vals": [f"{name}$"]},
            {"type": "objectSid", "vals": [sid_to_binary(sid)]},
        ])

    @patch("taskhound.resolver.backends.ldap.ldapasn1_impacket.SearchResultEntry", _FakeLdapEntry)
    @patch("taskhound.resolver.backends.ldap.get_ldap_connection")
    def test_batches_on_one_connection_and_reuses_cache(self, mock_get_conn):
        names = [f"HOST{i:02d}" for i in range(25)]
        sid_map = {name: f"S-1-5-21-111-222-333-{1000 + i}" for i, name in enumerate(names)}
        fake_conn = MagicMock()

        def search_side_effect(**kwargs):
            search_filter = kwargs["searchFilter"]
            return [
                self._ldap_entry(name, sid_map[name])
                for name in names
                if f"(cn={name})" in search_filter
            ]

        fake_conn.search.side_effect = search_side_effect
        mock_get_conn.return_value = fake_conn

        targets = [f"{name.lower()}.corp.local" for name in names] + ["192.168.1.10"]
        resolved = prefetch_computer_sids(
            targets,
            domain="corp.local",
            dc_ip="10.0.0.1",
            username="user",
            password="pass",
            ldap_domain="ldap.corp.local",
            ldap_user="ldapuser",
            ldap_password="ldappass",
        )

        self.assertEqual(resolved, sid_map)
        self.assertEqual(mock_get_conn.call_count, 1)
        self.assertEqual(fake_conn.search.call_count, 2)

        conn_kwargs = mock_get_conn.call_args.kwargs
        self.assertEqual(conn_kwargs["domain"], "ldap.corp.local")
        self.assertEqual(conn_kwargs["username"], "ldapuser")
        filters = [call.kwargs["searchFilter"] for call in fake_conn.search.call_args_list]
        self.assertTrue(all("(|" in f and "(cn=HOST" in f for f in filters))
        self.assertEqual(filters[0].count("(cn="), 20)
        self.assertEqual(filters[1].count("(cn="), 5)

        # Second run is fully served from cache: zero new connections or searches.
        fake_conn.search.reset_mock()
        mock_get_conn.reset_mock()
        resolved_again = prefetch_computer_sids(
            targets[:-1],
            domain="corp.local",
            ldap_domain="ldap.corp.local",
        )
        self.assertEqual(resolved_again, sid_map)
        self.assertEqual(fake_conn.search.call_count, 0)
        self.assertEqual(mock_get_conn.call_count, 0)

        # Cache key uses the effective LDAP domain and is shared with resolve_name_to_sid().
        self.assertEqual(
            resolve_name_to_sid("HOST00", domain="ldap.corp.local", is_computer=True),
            sid_map["HOST00"],
        )
        self.assertEqual(mock_get_conn.call_count, 0)

    @patch("taskhound.resolver.backends.ldap.ldapasn1_impacket.SearchResultEntry", _FakeLdapEntry)
    @patch("taskhound.resolver.backends.ldap.get_ldap_connection")
    def test_allows_kerberos_and_aes_key_without_password(self, mock_get_conn):
        fake_conn = MagicMock()
        fake_conn.search.return_value = []
        mock_get_conn.return_value = fake_conn

        for auth_kwargs in ({"kerberos": True}, {"aes_key": "aa" * 16}):
            mock_get_conn.reset_mock()
            prefetch_computer_sids(
                ["host1.corp.local"],
                domain="corp.local",
                dc_ip="10.0.0.1",
                username="user",
                **auth_kwargs,
            )
            mock_get_conn.assert_called_once()
            conn_kwargs = mock_get_conn.call_args.kwargs
            self.assertEqual(conn_kwargs["kerberos"], auth_kwargs.get("kerberos", False))
            self.assertEqual(conn_kwargs["aes_key"], auth_kwargs.get("aes_key"))

    @patch("taskhound.resolver.backends.ldap.ldapasn1_impacket.SearchResultEntry", _FakeLdapEntry)
    @patch("taskhound.resolver.backends.ldap.get_ldap_connection")
    def test_bloodhound_dollar_suffix_uses_effective_domain_cache_key(self, mock_get_conn):
        hv_loader = MagicMock()
        hv_loader.loaded = True
        hv_loader.hv_computers = {"HOST1$": "S-1-5-21-111-222-333-1001"}

        resolved = prefetch_computer_sids(
            ["host1.corp.local"],
            domain="corp.local",
            ldap_domain="ldap.corp.local",
            hv_loader=hv_loader,
        )

        self.assertEqual(resolved, {"HOST1": "S-1-5-21-111-222-333-1001"})
        mock_get_conn.assert_not_called()
        self.assertEqual(
            resolve_name_to_sid("HOST1", domain="ldap.corp.local", is_computer=True),
            "S-1-5-21-111-222-333-1001",
        )
        mock_get_conn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
