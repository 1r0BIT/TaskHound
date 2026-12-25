"""
Tests for BloodHound connector module.
"""
import json
from unittest.mock import MagicMock, patch

from taskhound.connectors.bloodhound import (
    BloodHoundConnector,
    _safe_get_sam,
)
from taskhound.output.bloodhound import _get_alternate_protocol_uri


class TestSafeGetSam:
    """Tests for _safe_get_sam helper function"""

    def test_returns_lowercase_value(self):
        """Should return lowercase SAM account name"""
        data = {"SamAccountName": "ADMIN"}
        result = _safe_get_sam(data, "SamAccountName")

        assert result == "admin"

    def test_handles_none_value(self):
        """Should return empty string for None value"""
        data = {"SamAccountName": None}
        result = _safe_get_sam(data, "SamAccountName")

        assert result == ""

    def test_handles_missing_key(self):
        """Should return empty string for missing key"""
        data = {}
        result = _safe_get_sam(data, "SamAccountName")

        assert result == ""

    def test_handles_non_string_value(self):
        """Should convert non-string to lowercase string"""
        data = {"SamAccountName": 123}
        result = _safe_get_sam(data, "SamAccountName")

        assert result == "123"

    def test_handles_already_lowercase(self):
        """Should keep already lowercase value"""
        data = {"samaccountname": "user"}
        result = _safe_get_sam(data, "samaccountname")

        assert result == "user"

    def test_handles_empty_string(self):
        """Should return empty string for empty string value"""
        data = {"SamAccountName": ""}
        result = _safe_get_sam(data, "SamAccountName")

        assert result == ""


class TestBloodHoundConnectorInit:
    """Tests for BloodHoundConnector initialization"""

    def test_init_connection(self):
        """Should initialize connector"""
        connector = BloodHoundConnector(
            ip="192.168.1.1",
            username="admin",
            password="password"
        )

        assert connector.ip == "192.168.1.1"
        assert connector.username == "admin"


    def test_init_with_api_key(self):
        """Should initialize with API key"""
        connector = BloodHoundConnector(
            ip="192.168.1.1",
            api_key="test_api_key",
            api_key_id="test_key_id"
        )

        assert connector.api_key == "test_api_key"
        assert connector.api_key_id == "test_key_id"

    def test_init_with_custom_timeout(self):
        """Should set custom timeout"""
        connector = BloodHoundConnector(
            ip="192.168.1.1",
            timeout=300
        )

        assert connector.timeout == 300

    def test_init_default_timeout(self):
        """Should set default timeout of 120"""
        connector = BloodHoundConnector(
            ip="192.168.1.1",
        )

        assert connector.timeout == 120

    def test_init_with_url_scheme(self):
        """Should handle URL with scheme"""
        connector = BloodHoundConnector(
            ip="https://bloodhound.domain.lab",
            username="admin",
            password="password"
        )

        assert "bloodhound.domain.lab" in connector.ip


class TestBloodHoundConnectorRunCypherQuery:
    """Tests for run_cypher_query method"""

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_routes_to_bhce(self):
        """Should route BHCE to REST API method"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.authenticator = MagicMock()

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"data": {"nodes": []}}
        connector.authenticator.request.return_value = mock_response

        result = connector.run_cypher_query("MATCH (n) RETURN n")

        assert result == {"data": {"nodes": []}}
        connector.authenticator.request.assert_called_once()




    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_successful_query(self):
        """Should execute successful cypher query"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.authenticator = MagicMock()

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"data": {"nodes": []}}
        connector.authenticator.request.return_value = mock_response

        result = connector.run_cypher_query("MATCH (n) RETURN n")

        assert result == {"data": {"nodes": []}}

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_failed_query_returns_none(self):
        """Should return None on failed query"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.authenticator = MagicMock()

        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Bad Request"
        connector.authenticator.request.return_value = mock_response

        result = connector.run_cypher_query("INVALID QUERY")

        assert result is None

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_empty_query_404_returns_empty_result(self):
        """Should normalize a falsey BHCE 404 response into an empty result"""
        import requests

        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.authenticator = MagicMock()

        mock_response = requests.Response()
        mock_response.status_code = 404
        mock_response._content = b'{"errors":[{"message":"resource not found"}]}'
        connector.authenticator.request.return_value = mock_response

        result = connector.run_cypher_query("MATCH (n) RETURN n")

        assert result == {"data": {"data": [], "nodes": {}, "edges": [], "literals": []}}

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_handles_request_exception(self):
        """Should handle request exceptions gracefully"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.authenticator = MagicMock()
        connector.authenticator.request.side_effect = Exception("Connection failed")

        result = connector.run_cypher_query("MATCH (n) RETURN n")

        assert result is None




class TestBloodHoundConnectorConnectAndQuery:
    """Tests for connect_and_query method"""

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    @patch.object(BloodHoundConnector, '_query_bhce')
    def test_routes_to_bhce(self, mock_query_bhce):
        """Should route to BHCE query method"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        mock_query_bhce.return_value = True

        result = connector.connect_and_query()

        assert result is True
        mock_query_bhce.assert_called_once()



    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    @patch.object(BloodHoundConnector, '_query_bhce')
    def test_handles_exception(self, mock_query_bhce):
        """Should handle exceptions gracefully"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        mock_query_bhce.side_effect = Exception("Connection failed")

        result = connector.connect_and_query()

        assert result is False


class TestBloodHoundConnectorQueryBHCE:
    """Tests for _query_bhce method"""

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_connection_refused(self):
        """Should handle connection refused"""
        import requests

        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.ip = "192.168.1.1"
        connector.authenticator = MagicMock()
        connector.authenticator.request.side_effect = requests.exceptions.ConnectionError()

        result = connector._query_bhce()

        assert result is False

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_timeout_error(self):
        """Should handle timeout"""
        import requests

        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.ip = "192.168.1.1"
        connector.authenticator = MagicMock()
        connector.authenticator.request.side_effect = requests.exceptions.Timeout()

        result = connector._query_bhce()

        assert result is False

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_version_check_failure(self):
        """Should return False if version check fails"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.ip = "192.168.1.1"
        connector.authenticator = MagicMock()

        # First call for version check returns error
        mock_response = MagicMock()
        mock_response.status_code = 401
        connector.authenticator.request.return_value = mock_response

        result = connector._query_bhce()

        assert result is False

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_empty_graph_query_404_treated_as_empty_result(self):
        """Should treat BHCE's 404 for an empty Cypher result as zero high-value users"""
        import requests

        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.users_data = {}
        connector.authenticator = MagicMock()

        version_response = requests.Response()
        version_response.status_code = 200
        query_response = requests.Response()
        query_response.status_code = 404
        query_response._content = b'{"errors":[{"message":"resource not found"}]}'
        connector.authenticator.request.side_effect = [version_response, query_response]

        result = connector._query_bhce()

        assert result is True
        assert connector.users_data == {}


class TestBloodHoundConnectorGetUsersData:
    """Tests for get_users_data method"""

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_returns_users_data(self):
        """Should return users data dict"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.users_data = {"admin": {"sid": "S-1-5-21-xxx"}}

        result = connector.get_users_data()

        assert result == {"admin": {"sid": "S-1-5-21-xxx"}}

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_returns_empty_dict_when_no_data(self):
        """Should return empty dict when no data"""
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.users_data = {}

        result = connector.get_users_data()

        assert result == {}


class TestGetAlternateProtocolUri:
    """Tests for _get_alternate_protocol_uri helper function"""

    def test_http_to_https_keeps_port(self):
        """Should convert http to https keeping the same port"""
        result = _get_alternate_protocol_uri("http://localhost:8080")
        assert result == "https://localhost:8080"

    def test_https_to_http_keeps_port(self):
        """Should convert https to http keeping the same port"""
        result = _get_alternate_protocol_uri("https://localhost:8080")
        assert result == "http://localhost:8080"

    def test_http_custom_port_preserved(self):
        """Should preserve custom ports when converting http to https"""
        result = _get_alternate_protocol_uri("http://localhost:9090")
        assert result == "https://localhost:9090"

    def test_https_custom_port_preserved(self):
        """Should preserve custom ports when converting https to http"""
        result = _get_alternate_protocol_uri("https://localhost:9443")
        assert result == "http://localhost:9443"

    def test_with_fqdn(self):
        """Should handle fully qualified domain names"""
        result = _get_alternate_protocol_uri("http://bloodhound.domain.lab:8080")
        assert result == "https://bloodhound.domain.lab:8080"

    def test_with_ip_address(self):
        """Should handle IP addresses"""
        result = _get_alternate_protocol_uri("https://192.168.1.100:443")
        assert result == "http://192.168.1.100:443"

    def test_unknown_scheme_returns_none(self):
        """Should return None for unknown schemes"""
        result = _get_alternate_protocol_uri("ftp://localhost:21")
        assert result is None


class TestBloodHoundConnectorTimeoutInit:
    """Timeout defaults and full URI preservation on the resolver connector."""

    def test_none_timeout_falls_back_to_default(self):
        connector = BloodHoundConnector(
            ip="https://bh.example.com:9443",
            timeout=None,
        )

        assert connector.timeout == 120
        assert connector.authenticator.timeout == 120
        assert connector.authenticator.base_url == "https://bh.example.com:9443"


class TestBloodHoundConnectorGroupBatching:
    """Group memberships are fetched in one batched Cypher query, not N+1."""

    @staticmethod
    def _response(payload):
        response = MagicMock()
        response.status_code = 200
        response.text = json.dumps(payload)
        response.json.return_value = payload
        return response

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_query_bhce_batches_group_lookups(self):
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.users_data = {}
        connector.authenticator = MagicMock()
        connector.authenticator.base_url = "http://localhost:8080"

        comprehensive = {
            "data": {
                "nodes": {
                    "u1": {
                        "kind": "User",
                        "properties": {
                            "objectid": "S-1-5-21-1001",
                            "samaccountname": "alice",
                            "highvalue": True,
                        },
                    },
                    "u2": {
                        "kind": "User",
                        "properties": {
                            "objectid": "S-1-5-21-1002",
                            "samaccountname": "bob",
                            "highvalue": True,
                        },
                    },
                    "u3": {
                        "kind": "User",
                        "properties": {
                            "objectid": "S-1-5-21-1003",
                            "samaccountname": "carol",
                            "highvalue": True,
                        },
                    },
                }
            }
        }
        groups = {
            "data": {
                "nodes": {
                    "u1": {"kind": "User", "properties": {"samaccountname": "alice"}},
                    "g1": {
                        "kind": "Group",
                        "properties": {"objectid": "S-1-5-21-512", "name": "Domain Admins"},
                    },
                },
                "edges": [{"kind": "MemberOf", "source": "u1", "target": "g1"}],
            }
        }
        connector.authenticator.request.side_effect = [
            self._response({}),
            self._response(comprehensive),
            self._response(groups),
        ]

        with patch("taskhound.connectors.bloodhound.status"), \
             patch("taskhound.connectors.bloodhound.info"), \
             patch("taskhound.connectors.bloodhound.good"), \
             patch("taskhound.connectors.bloodhound.warn"):
            assert connector._query_bhce() is True

        # version check + comprehensive query + ONE batched group query
        assert connector.authenticator.request.call_count == 3
        batch_query = connector.authenticator.request.call_args_list[2].args[2]["query"]
        assert "IN [" in batch_query
        assert "alice" in batch_query and "bob" in batch_query and "carol" in batch_query

        assert connector.users_data["alice"]["groups"] == ["S-1-5-21-512"]
        assert connector.users_data["alice"]["group_names"] == ["Domain Admins"]
        assert connector.users_data["bob"]["groups"] == []
        assert connector.users_data["carol"]["groups"] == []

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_get_user_groups_bhce_caches_per_username(self):
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        with patch.object(
            connector,
            "_get_users_groups_bhce",
            return_value={"alice": (["S-1-5-21-512"], ["Domain Admins"])},
        ) as batch:
            first = connector._get_user_groups_bhce("Alice")
            second = connector._get_user_groups_bhce("alice")

        assert first == second == (["S-1-5-21-512"], ["Domain Admins"])
        batch.assert_called_once()

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_single_user_groups_fallback_for_group_nodes_only(self):
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        connector.run_cypher_query = MagicMock(
            return_value={
                "data": {
                    "nodes": {
                        "g1": {
                            "kind": "Group",
                            "properties": {"objectid": "S-1-5-21-512", "name": "Domain Admins"},
                        }
                    }
                }
            }
        )

        assert connector._get_user_groups_bhce("alice") == (
            ["S-1-5-21-512"],
            ["Domain Admins"],
        )


class TestCrossDomainUserMemoization:
    """Cross-domain validation is memoized per (domain, user) on the connector."""

    @patch.object(BloodHoundConnector, '__init__', lambda x, **kwargs: None)
    def test_validate_and_resolve_memoized_per_domain_user(self):
        connector = BloodHoundConnector.__new__(BloodHoundConnector)
        with patch.object(
            connector,
            "query_domain_by_netbios",
            return_value={"name": "OTHER.LAB", "objectid": "S-1-5-21-9"},
        ) as query_domain, patch.object(
            connector,
            "query_user_by_upn",
            return_value={"name": "ADMIN@OTHER.LAB", "objectid": "S-1-5-21-9-500", "node_id": "n1"},
        ) as query_user:
            first = connector.validate_and_resolve_cross_domain_user("OTHER", "ADMIN")
            second = connector.validate_and_resolve_cross_domain_user("other", "admin")

            assert first == second
            assert first["name"] == "ADMIN@OTHER.LAB"
            query_domain.assert_called_once()
            query_user.assert_called_once()

            connector.validate_and_resolve_cross_domain_user("OTHER", "OTHERUSER")

        # A different user is a distinct cache key.
        assert query_domain.call_count == 2
        assert query_user.call_count == 2
