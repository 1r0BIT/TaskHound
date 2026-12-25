"""Tests for taskhound/output/bloodhound.py - BloodHound upload utilities."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
import requests

from taskhound.output.bloodhound import (
    extract_host_from_connector,
    normalize_bloodhound_connector,
)


class TestNormalizeBloodHoundConnector:
    """Tests for normalize_bloodhound_connector function."""

    def test_hostname_only_bhce(self):
        """Hostname without scheme becomes http with port 8080 for BHCE."""
        result = normalize_bloodhound_connector("localhost")
        assert result == "http://localhost:8080"

    def test_ip_only_bhce(self):
        """IP address becomes http with port 8080 for BHCE."""
        result = normalize_bloodhound_connector("192.0.2.54")
        assert result == "http://192.0.2.54:8080"

    def test_http_without_port_bhce(self):
        """HTTP scheme without port gets default 8080 for BHCE."""
        result = normalize_bloodhound_connector("http://localhost")
        assert result == "http://localhost:8080"

    def test_https_without_port_bhce(self):
        """HTTPS scheme without port gets 443 for BHCE."""
        result = normalize_bloodhound_connector("https://bh.domain.com")
        assert result == "https://bh.domain.com:443"

    def test_explicit_port_preserved_bhce(self):
        """Explicitly specified port is preserved for BHCE."""
        result = normalize_bloodhound_connector("http://localhost:9090")
        assert result == "http://localhost:9090"






class TestExtractHostFromConnector:
    """Tests for extract_host_from_connector function."""

    def test_http_url(self):
        """Extracts hostname from HTTP URL."""
        result = extract_host_from_connector("http://bh.example.com:8080")
        assert result == "bh.example.com"

    def test_ip_address_in_url(self):
        """Extracts IP address from URL."""
        result = extract_host_from_connector("http://192.0.2.54:8080")
        assert result == "192.0.2.54"

    def test_url_without_port(self):
        """Extracts hostname from URL without explicit port."""
        result = extract_host_from_connector("http://bloodhound.domain.com")
        assert result == "bloodhound.domain.com"

    def test_hostname_without_scheme(self):
        """Returns the host part for a bare host:port value."""
        assert extract_host_from_connector("192.168.1.1:8080") == "192.168.1.1"

    def test_empty_host_returns_empty_string(self):
        """URL with missing host returns an empty string rather than crashing."""
        assert extract_host_from_connector("http://:8080") == ""

    def test_bare_hostname(self):
        """Handles bare hostname without scheme or port."""
        result = extract_host_from_connector("myserver")
        assert result == "myserver"


class TestNormalizeEdgeCases:
    """Edge case tests for connector normalization."""

    def test_empty_string(self):
        """Empty input yields an empty host with the default port."""
        assert normalize_bloodhound_connector("") == "http://:8080"

    def test_special_characters_in_hostname(self):
        """Handles hostnames with valid special characters."""
        result = normalize_bloodhound_connector("bh-server.corp.local")
        assert "bh-server.corp.local" in result

    def test_ipv4_address(self):
        """Handles IPv4 addresses correctly."""
        result = normalize_bloodhound_connector("10.0.0.1")
        assert "10.0.0.1" in result
        assert ":8080" in result

    def test_preserves_custom_port_https(self):
        """Preserves custom port for HTTPS URLs."""
        result = normalize_bloodhound_connector("https://bh.domain.com:9443")
        assert result == "https://bh.domain.com:9443"


class TestSchemaInstallWiring:
    """The migration's core behavior: install the v9 extension schema once, after auth and
    BEFORE the upload loop, in BOTH upload entrypoints — and a failed install (pre-v9 404)
    must NOT abort the upload (handoff §7: fall back to a generic, Cypher-only upload)."""

    def test_batch_installs_schema_before_upload(self):
        from taskhound.output import bloodhound

        order = []
        auth = Mock()
        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=auth), \
             patch.object(bloodhound, "_install_schema",
                          side_effect=lambda a: order.append("install") or True) as inst, \
             patch.object(bloodhound, "_upload_file",
                          side_effect=lambda *a, **k: order.append("upload") or True) as up:
            results = bloodhound.upload_opengraph_batch(["a.json", "b.json"], "http://localhost:8080")

        inst.assert_called_once_with(auth)
        assert up.call_count == 2
        assert order == ["install", "upload", "upload"]  # schema must precede every upload
        assert results == [True, True]

    def test_failed_install_does_not_abort_upload(self):
        from taskhound.output import bloodhound

        auth = Mock()
        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=auth), \
             patch.object(bloodhound, "_install_schema", return_value=False), \
             patch.object(bloodhound, "_upload_file", return_value=True) as up:
            results = bloodhound.upload_opengraph_batch(["a.json"], "http://localhost:8080")

        up.assert_called_once()  # pre-v9 install failure still proceeds to a generic upload
        assert results == [True]


class TestTryAuthenticateApiKeyProbe:
    """API-key auth probe must only accept HTTP 200."""

    def test_rejects_non_200_probe(self):
        from taskhound.output import bloodhound

        for status_code in (401, 403, 404, 500):
            response = Mock(status_code=status_code)
            with patch.object(bloodhound.BloodHoundAuthenticator, "request", return_value=response), \
                 patch.object(bloodhound, "info"), patch.object(bloodhound, "warn"):
                result = bloodhound._try_authenticate(
                    "http://localhost:8080", api_key="key", api_key_id="id"
                )

            assert result is None, f"HTTP {status_code} must not authenticate"

    def test_accepts_200_probe_and_passes_timeout(self):
        from taskhound.output import bloodhound

        response = Mock(status_code=200)
        with patch.object(bloodhound, "BloodHoundAuthenticator") as auth_cls:
            auth = auth_cls.return_value
            auth.request.return_value = response
            result = bloodhound._try_authenticate(
                "http://localhost:8080", api_key="key", api_key_id="id", timeout=77
            )

        assert result is auth
        assert auth_cls.call_args.kwargs["timeout"] == 77
        assert auth.request.call_args.args == ("GET", "/api/version")

    def test_defaults_to_module_timeout_constant(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "BloodHoundAuthenticator") as auth_cls, \
             patch.object(bloodhound, "good"):
            auth = auth_cls.return_value
            auth.get_token.return_value = "token"
            result = bloodhound._try_authenticate(
                "http://localhost:8080", username="admin", password="secret"
            )

        assert result is auth
        assert auth_cls.call_args.kwargs["timeout"] == bloodhound.TIMEOUT


class TestTimeoutPropagation:
    """bh_timeout must be forwarded through upload/auth entrypoints."""

    def test_upload_batch_forwards_timeout(self):
        from taskhound.output import bloodhound

        auth = Mock()
        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=auth) as auth_mock, \
             patch.object(bloodhound, "_install_schema", return_value=False), \
             patch.object(bloodhound, "_upload_file", return_value=True):
            results = bloodhound.upload_opengraph_batch(
                ["a.json"], "http://localhost:8080", timeout=77
            )

        assert results == [True]
        assert auth_mock.call_args.kwargs["timeout"] == 77

    def test_fallback_forwards_timeout_to_both_protocol_attempts(self):
        from taskhound.output import bloodhound

        ok = Mock()
        with patch.object(bloodhound, "_try_authenticate", side_effect=[None, ok]) as try_auth, \
             patch.object(bloodhound, "warn"), patch.object(bloodhound, "status"):
            result = bloodhound._authenticate_with_fallback(
                "http://localhost:8080", username="u", password="p", timeout=77
            )

        assert result is ok
        assert try_auth.call_count == 2
        assert try_auth.call_args.kwargs["timeout"] == 77


class TestWaitForJobCompletion:
    """Upload job polling must honor its wall-clock deadline and paginate."""

    @staticmethod
    def _response(payload):
        response = Mock(status_code=200)
        response.json.return_value = payload
        return response

    def test_returns_at_monotonic_deadline(self):
        from taskhound.output import bloodhound

        clock = {"now": 0.0}
        sleeps = []

        def fake_monotonic():
            return clock["now"]

        def fake_sleep(seconds):
            sleeps.append(seconds)
            clock["now"] += seconds

        auth = Mock()
        auth.request.return_value = self._response({"data": [{"id": 42, "status": 0}]})

        with patch.object(bloodhound.time, "monotonic", side_effect=fake_monotonic), \
             patch.object(bloodhound.time, "sleep", side_effect=fake_sleep), \
             patch.object(bloodhound, "info"), patch.object(bloodhound, "warn"):
            result = bloodhound._wait_for_job_completion(auth, 42, max_wait_time=300)

        assert result is False
        assert clock["now"] <= 300.000001
        assert clock["now"] >= 300 - 1e-6
        assert max(sleeps) <= 10.0

    def test_finds_job_on_later_page(self):
        from taskhound.output import bloodhound

        page1 = [{"id": i, "status": 2} for i in range(1, 101)]
        page2 = [{"id": 999, "status": 2, "failed_files_count": 0}]
        auth = Mock()
        auth.request.side_effect = [
            self._response({"data": page1}),
            self._response({"data": page2}),
        ]

        with patch.object(bloodhound.time, "sleep"), \
             patch.object(bloodhound, "status"), patch.object(bloodhound, "info"):
            result = bloodhound._wait_for_job_completion(
                auth, 999, max_wait_time=5, initial_delay=0.01
            )

        assert result is True
        endpoints = [call.args[1] for call in auth.request.call_args_list]
        assert "/api/v2/file-upload?skip=0&limit=100" in endpoints
        assert "/api/v2/file-upload?skip=100&limit=100" in endpoints

    def test_falls_back_to_direct_job_lookup_without_looping(self):
        from taskhound.output import bloodhound

        page = [{"id": i, "status": 2} for i in range(1, 101)]

        def fake_request(method, endpoint):
            if endpoint == "/api/v2/file-upload/999":
                return self._response({"data": {"id": 999, "status": 2, "failed_files_count": 0}})
            return self._response({"data": page})

        auth = Mock()
        auth.request.side_effect = fake_request

        with patch.object(bloodhound.time, "sleep"), \
             patch.object(bloodhound, "status"), patch.object(bloodhound, "info"):
            result = bloodhound._wait_for_job_completion(
                auth, 999, max_wait_time=5, initial_delay=0.01
            )

        assert result is True
        endpoints = [call.args[1] for call in auth.request.call_args_list]
        assert "/api/v2/file-upload/999" in endpoints
        # Same page returned for skip=0 and skip=100 must not loop indefinitely.
        list_calls = [e for e in endpoints if e.startswith("/api/v2/file-upload?")]
        assert list_calls == ["/api/v2/file-upload?skip=0&limit=100", "/api/v2/file-upload?skip=100&limit=100"]


class _FakeResponse:
    """Minimal requests.Response stand-in for upload API tests."""

    def __init__(self, status_code=200, payload=None, text="", json_error=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self._json_error = json_error

    def json(self):
        if self._json_error is not None:
            raise self._json_error
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")


class _FakeAuthenticator:
    """Records request() calls and replays prescribed responses or raises."""

    def __init__(self, responses, timeout=30):
        self._responses = list(responses)
        self.timeout = timeout
        self.calls = []

    def request(self, method, endpoint, body=None, headers=None):
        self.calls.append(
            {"method": method, "endpoint": endpoint, "body": body, "headers": headers}
        )
        item = self._responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class _FakeClock:
    """Deterministic clock; each sleep advances time so polling terminates."""

    def __init__(self, step=1.0):
        self.now = 0.0
        self.step = step
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += max(seconds, self.step)


def _list_page(*jobs):
    return _FakeResponse(payload={"data": list(jobs)})


def _completed_job(job_id, **fields):
    return {"id": job_id, "status": 2, "failed_files_count": 0, **fields}


@pytest.fixture
def upload_env():
    """Patch upload logs, spinner and sleep clock; yield handles for assertions."""
    from taskhound.output import bloodhound

    clock = _FakeClock()
    logs = Mock()
    spinners = []

    @contextmanager
    def fake_spinner(description):
        spinners.append(description)
        yield

    with patch.object(bloodhound.time, "monotonic", clock.monotonic), \
         patch.object(bloodhound.time, "sleep", clock.sleep), \
         patch.object(bloodhound, "spinner", fake_spinner), \
         patch.object(bloodhound, "warn", logs.warn), \
         patch.object(bloodhound, "info", logs.info), \
         patch.object(bloodhound, "status", logs.status), \
         patch.object(bloodhound, "good", logs.good):
        yield SimpleNamespace(clock=clock, logs=logs, spinners=spinners)


class TestInstallSchema:
    """Fake-authenticator tests for PUT /api/v2/extensions."""

    @pytest.mark.parametrize("status_code", [200, 201])
    def test_accepts_success_status_codes(self, status_code):
        from taskhound.opengraph.schema import EXTENSION_SCHEMA
        from taskhound.output import bloodhound

        auth = Mock()
        auth.request.return_value = _FakeResponse(status_code=status_code)
        with patch.object(bloodhound, "warn"):
            assert bloodhound._install_schema(auth) is True
        auth.request.assert_called_once_with("PUT", "/api/v2/extensions", EXTENSION_SCHEMA)

    def test_returns_false_when_request_returns_none(self):
        from taskhound.output import bloodhound

        auth = Mock()
        auth.request.return_value = None
        with patch.object(bloodhound, "warn") as warn:
            assert bloodhound._install_schema(auth) is False
        warn.assert_not_called()

    def test_warns_with_truncated_body_on_rejection(self):
        from taskhound.output import bloodhound

        auth = Mock()
        auth.request.return_value = _FakeResponse(status_code=404, text="x" * 250)
        with patch.object(bloodhound, "warn") as warn:
            assert bloodhound._install_schema(auth) is False
        message = warn.call_args.args[0]
        assert "HTTP 404" in message
        assert "x" * 200 in message
        assert "x" * 201 not in message


class TestUploadBatchFailurePaths:
    """Batch upload entrypoint paths before per-file upload."""

    def test_missing_requests_dependency_returns_false_per_file(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "HAS_REQUESTS", False), \
             patch.object(bloodhound, "warn") as warn, \
             patch.object(bloodhound, "_authenticate_with_fallback") as auth_mock:
            result = bloodhound.upload_opengraph_batch(["a.json", "b.json"], "http://localhost:8080")
        assert result == [False, False]
        assert "requests" in warn.call_args.args[0]
        auth_mock.assert_not_called()

    def test_auth_failure_returns_false_per_file_without_uploading(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=None), \
             patch.object(bloodhound, "_install_schema") as install, \
             patch.object(bloodhound, "_upload_file") as upload:
            result = bloodhound.upload_opengraph_batch(["a.json", "b.json"], "http://localhost:8080")
        assert result == [False, False]
        install.assert_not_called()
        upload.assert_not_called()

    def test_logs_schema_install_and_status_per_file(self):
        from taskhound.output import bloodhound

        auth = Mock()
        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=auth), \
             patch.object(bloodhound, "_install_schema", return_value=True), \
             patch.object(bloodhound, "_upload_file", side_effect=[True, False]), \
             patch.object(bloodhound, "status") as status, \
             patch.object(bloodhound, "good") as good, \
             patch.object(bloodhound, "warn"):
            result = bloodhound.upload_opengraph_batch(["a.json", "b.json"], "http://localhost:8080")
        assert result == [True, False]
        assert status.call_count == 2
        assert "Extension schema installed" in good.call_args.args[0]

    def test_warns_when_schema_install_rejected(self):
        from taskhound.output import bloodhound

        auth = Mock()
        with patch.object(bloodhound, "_authenticate_with_fallback", return_value=auth), \
             patch.object(bloodhound, "_install_schema", return_value=False), \
             patch.object(bloodhound, "_upload_file", return_value=True), \
             patch.object(bloodhound, "good") as good, \
             patch.object(bloodhound, "warn") as warn, \
             patch.object(bloodhound, "status"):
            result = bloodhound.upload_opengraph_batch(["a.json"], "http://localhost:8080")
        assert result == [True]
        good.assert_not_called()
        assert "Extension schema not installed" in warn.call_args.args[0]


class TestAuthenticatePaths:
    """Fake-authenticator tests for _try_authenticate failure paths."""

    def test_password_token_failure_returns_none(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "BloodHoundAuthenticator") as auth_cls, \
             patch.object(bloodhound, "good") as good, \
             patch.object(bloodhound, "warn"):
            auth_cls.return_value.get_token.return_value = None
            result = bloodhound._try_authenticate(
                "http://localhost:8080", username="admin", password="bad"
            )
        assert result is None
        good.assert_not_called()

    def test_api_key_probe_none_response_returns_none(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "BloodHoundAuthenticator") as auth_cls, \
             patch.object(bloodhound, "info"), patch.object(bloodhound, "warn"):
            auth_cls.return_value.request.return_value = None
            result = bloodhound._try_authenticate(
                "http://localhost:8080", api_key="key", api_key_id="id"
            )
        assert result is None

    def test_unexpected_constructor_error_returns_none(self):
        from taskhound.output import bloodhound

        with patch.object(bloodhound, "BloodHoundAuthenticator", side_effect=RuntimeError("boom")), \
             patch.object(bloodhound, "warn") as warn:
            result = bloodhound._try_authenticate(
                "http://localhost:8080", username="admin", password="secret"
            )
        assert result is None
        assert "boom" in warn.call_args.args[0]


class TestAlternateProtocolFallback:
    """Scheme swap helper and shared fallback runner."""

    @pytest.mark.parametrize(
        ("uri", "expected"),
        [
            ("http://localhost:8080", "https://localhost:8080"),
            ("http://localhost", "https://localhost"),
            ("http://localhost:8080/api/v2", "https://localhost:8080/api/v2"),
            ("https://bh.example.com:443", "http://bh.example.com:443"),
            ("https://bh.example.com", "http://bh.example.com"),
        ],
    )
    def test_swaps_scheme_and_keeps_port_and_path(self, uri, expected):
        from taskhound.output.bloodhound import _get_alternate_protocol_uri

        assert _get_alternate_protocol_uri(uri) == expected

    @pytest.mark.parametrize("uri", ["ftp://bh.example.com:21", "bh.example.com:8080"])
    def test_returns_none_for_non_http_schemes(self, uri):
        from taskhound.output.bloodhound import _get_alternate_protocol_uri

        assert _get_alternate_protocol_uri(uri) is None

    def test_first_attempt_success_skips_fallback(self):
        from taskhound.output import bloodhound

        attempts = []
        result = bloodhound._try_with_protocol_fallback(
            "http://localhost:8080", lambda uri: attempts.append(uri) or "connected"
        )
        assert result == "connected"
        assert attempts == ["http://localhost:8080"]

    def test_falls_back_to_alternate_scheme(self):
        from taskhound.output import bloodhound

        attempts = []

        def try_fn(uri):
            attempts.append(uri)
            return "connected" if uri.startswith("https://") else None

        with patch.object(bloodhound, "warn") as warn, patch.object(bloodhound, "status") as status:
            result = bloodhound._try_with_protocol_fallback("http://localhost:8080", try_fn)
        assert result == "connected"
        assert attempts == ["http://localhost:8080", "https://localhost:8080"]
        assert "Connection failed with http://" in warn.call_args.args[0]
        assert "Successfully connected using https://" in status.call_args.args[0]

    def test_returns_none_when_both_attempts_fail(self):
        from taskhound.output import bloodhound

        attempts = []

        def try_fn(uri):
            attempts.append(uri)
            return None

        with patch.object(bloodhound, "warn"), patch.object(bloodhound, "status") as status:
            result = bloodhound._try_with_protocol_fallback("https://localhost:8080", try_fn)
        assert result is None
        assert attempts == ["https://localhost:8080", "http://localhost:8080"]
        status.assert_not_called()

    def test_returns_none_without_alternate_for_unknown_scheme(self):
        from taskhound.output import bloodhound

        attempts = []
        with patch.object(bloodhound, "warn") as warn:
            result = bloodhound._try_with_protocol_fallback(
                "ftp://localhost:21", lambda uri: attempts.append(uri) or None
            )
        assert result is None
        assert attempts == ["ftp://localhost:21"]
        warn.assert_not_called()


class TestFindUploadJob:
    """Fake-authenticator tests for job lookup and direct fallback."""

    def test_returns_none_when_list_request_returns_none(self):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([None])
        assert bloodhound._find_upload_job(auth, 42) is None
        assert [c["endpoint"] for c in auth.calls] == ["/api/v2/file-upload?skip=0&limit=100"]

    def test_returns_match_from_first_page_without_fallback_lookup(self):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([_list_page({"id": 7}, {"id": 42, "status": 2})])
        assert bloodhound._find_upload_job(auth, 42) == {"id": 42, "status": 2}
        assert len(auth.calls) == 1

    def test_short_page_triggers_direct_lookup_list_payload(self):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            _list_page({"id": 1}),
            _FakeResponse(payload={"data": [{"id": 1}, "junk", {"id": 42, "status": 2}]}),
        ])
        assert bloodhound._find_upload_job(auth, 42) == {"id": 42, "status": 2}
        assert [c["endpoint"] for c in auth.calls] == [
            "/api/v2/file-upload?skip=0&limit=100",
            "/api/v2/file-upload/42",
        ]

    def test_direct_lookup_dict_payload(self):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            _list_page(),
            _FakeResponse(payload={"data": {"id": 42, "status": 1}}),
        ])
        assert bloodhound._find_upload_job(auth, 42) == {"id": 42, "status": 1}

    @pytest.mark.parametrize(
        "direct",
        [
            _FakeResponse(status_code=404, payload={"data": {}}),
            _FakeResponse(payload={"data": None}),
            _FakeResponse(payload={"data": [{"id": 1}, "junk"]}),
            _FakeResponse(payload={"data": {"id": 99}}),
        ],
    )
    def test_direct_lookup_non_matching_or_error_returns_none(self, direct):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([_list_page(), direct])
        assert bloodhound._find_upload_job(auth, 42) is None


class TestWaitForJobStatusHandling:
    """Fake-authenticator tests for upload job status transitions."""

    def test_string_completed_status_succeeds(self, upload_env):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            _list_page(_completed_job(7, status="completed"))
        ])
        result = bloodhound._wait_for_job_completion(auth, 7, max_wait_time=5)
        assert result is True
        upload_env.logs.status.assert_called_once_with("[+] Data uploaded (Job 7)")

    def test_uses_failed_files_fallback_key(self, upload_env):
        from taskhound.output import bloodhound

        job = {"id": 7, "status": 2, "failed_files": 0}
        auth = _FakeAuthenticator([_list_page(job)])
        assert bloodhound._wait_for_job_completion(auth, 7, max_wait_time=5) is True

    def test_completed_with_failures_logs_first_three_errors(self, upload_env):
        from taskhound.output import bloodhound

        job = {
            "id": 7,
            "status": 2,
            "failed_files_count": 4,
            "errors": ["e1", "e2", "e3", "e4"],
        }
        auth = _FakeAuthenticator([_list_page(job)])
        assert bloodhound._wait_for_job_completion(auth, 7, max_wait_time=5) is False

        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("completed with 4 failed files" in message for message in messages)
        for expected in ("e1", "e2", "e3"):
            assert any(expected in message for message in messages)
        assert not any("e4" in message for message in messages)

    @pytest.mark.parametrize(
        ("status", "extra", "expected"),
        [
            (3, {"status_message": "boom"}, "boom"),
            (4, {"error": "cancelled"}, "cancelled"),
            (5, {}, "Unknown error"),
            ("failed", {"status_message": "string fail"}, "string fail"),
        ],
    )
    def test_failed_statuses_return_false(self, upload_env, status, extra, expected):
        from taskhound.output import bloodhound

        job = {"id": 7, "status": status, **extra}
        auth = _FakeAuthenticator([_list_page(job)])
        assert bloodhound._wait_for_job_completion(auth, 7, max_wait_time=5) is False

        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any(f"Job 7 failed: {expected}" in message for message in messages)

    @pytest.mark.parametrize("unknown_status", [99, "mystery", ""])
    def test_unknown_status_logs_and_polls_again(self, upload_env, unknown_status):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            _list_page({"id": 7, "status": unknown_status}),
            _list_page(_completed_job(7)),
        ])
        result = bloodhound._wait_for_job_completion(
            auth, 7, max_wait_time=60, initial_delay=0.1, max_delay=0.2
        )
        assert result is True
        info_messages = [call.args[0] for call in upload_env.logs.info.call_args_list]
        assert len(info_messages) == 1
        assert "(attempt 1)" in info_messages[0]
        assert upload_env.logs.status.call_args.args[0].endswith("(Job 7)")

    def test_job_not_found_then_found_on_next_poll(self, upload_env):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            _list_page(),
            _FakeResponse(status_code=404),
            _list_page(_completed_job(42)),
        ])
        result = bloodhound._wait_for_job_completion(
            auth, 42, max_wait_time=60, initial_delay=1.0, max_delay=2.0
        )
        assert result is True
        info_messages = [call.args[0] for call in upload_env.logs.info.call_args_list]
        assert any("Job 42 not found in upload job list (attempt 1)" in message for message in info_messages)
        assert len(upload_env.clock.sleeps) == 2

    def test_poll_timeout_is_logged_and_retried(self, upload_env):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            requests.Timeout("slow"),
            _list_page(_completed_job(42)),
        ])
        result = bloodhound._wait_for_job_completion(
            auth, 42, max_wait_time=60, initial_delay=0.1
        )
        assert result is True
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("Timeout checking job status (attempt 1)" in message for message in messages)

    def test_poll_request_exception_is_logged_and_retried(self, upload_env):
        from taskhound.output import bloodhound

        auth = _FakeAuthenticator([
            requests.ConnectionError("reset by peer"),
            _list_page(_completed_job(42)),
        ])
        result = bloodhound._wait_for_job_completion(
            auth, 42, max_wait_time=60, initial_delay=0.1
        )
        assert result is True
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("reset by peer" in message for message in messages)

    def test_never_completes_logs_timeout_and_attempt_count(self, upload_env):
        from taskhound.output import bloodhound

        running = _list_page({"id": 42, "status": 0})
        auth = _FakeAuthenticator([running, running])
        result = bloodhound._wait_for_job_completion(
            auth, 42, max_wait_time=2, initial_delay=1.0, max_delay=10.0
        )
        assert result is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("Timeout waiting for job 42 after 2s (2 attempts)" in message for message in messages)


class TestUploadFile:
    """Fake-authenticator tests for the start -> upload -> end -> poll sequence."""

    @staticmethod
    def _write_og(tmp_path, content='{"graph": {"nodes": [], "edges": []}}'):
        path = tmp_path / "taskhound_opengraph.json"
        path.write_text(content)
        return path, content

    def test_start_upload_end_and_completion_sequence(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        path, content = self._write_og(tmp_path)
        auth = _FakeAuthenticator([
            _FakeResponse(payload={"data": {"id": 7}}),
            _FakeResponse(),
            _FakeResponse(),
            _list_page(_completed_job(7)),
        ])

        result = bloodhound._upload_file(auth, str(path), "OpenGraph")

        assert result is True
        assert upload_env.spinners == [f"Uploading OpenGraph data ({len(content)} bytes)"]
        assert [call["method"] for call in auth.calls] == ["POST", "POST", "POST", "GET"]
        assert [call["endpoint"] for call in auth.calls] == [
            "/api/v2/file-upload/start",
            "/api/v2/file-upload/7",
            "/api/v2/file-upload/7/end",
            "/api/v2/file-upload?skip=0&limit=100",
        ]
        assert auth.calls[0]["body"] == {}
        assert auth.calls[1]["body"] == content.encode()
        assert auth.calls[1]["headers"] == {"Content-Type": "application/json"}
        upload_env.logs.status.assert_called_with("[+] Data uploaded (Job 7)")

    def test_completion_failure_returns_false(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        auth = _FakeAuthenticator([
            _FakeResponse(payload={"data": {"id": 7}}),
            _FakeResponse(),
            _FakeResponse(),
            _list_page({"id": 7, "status": 3, "status_message": "bad graph"}),
        ])
        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("Job 7 failed: bad graph" in message for message in messages)

    @pytest.mark.parametrize(
        ("stage", "index", "expected_warning"),
        [
            ("start", 0, "Failed to start upload job"),
            ("upload", 1, "Failed to upload file content"),
            ("end", 2, "Failed to end upload job"),
        ],
    )
    def test_none_response_at_each_stage_fails(
        self, tmp_path, upload_env, stage, index, expected_warning
    ):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        responses = [
            _FakeResponse(payload={"data": {"id": 7}}),
            _FakeResponse(),
            _FakeResponse(),
        ]
        responses[index] = None
        auth = _FakeAuthenticator(responses)

        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert expected_warning in messages
        assert len(auth.calls) == index + 1

    @pytest.mark.parametrize("index", [0, 1, 2])
    def test_http_error_at_each_stage_is_network_error(self, tmp_path, upload_env, index):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        responses = [
            _FakeResponse(payload={"data": {"id": 7}}),
            _FakeResponse(),
            _FakeResponse(),
        ]
        responses[index] = _FakeResponse(status_code=500)
        auth = _FakeAuthenticator(responses)

        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("Network error uploading OpenGraph file: HTTP 500" in message for message in messages)
        assert len(auth.calls) == index + 1

    def test_timeout_at_start_uses_authenticator_timeout(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        auth = _FakeAuthenticator([requests.Timeout("slow")], timeout=77)
        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("request took longer than 77s" in message for message in messages)

    def test_timeout_during_upload_falls_back_to_module_timeout(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        auth = _FakeAuthenticator([
            _FakeResponse(payload={"data": {"id": 7}}),
            requests.Timeout("slow"),
        ])
        del auth.timeout
        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any(
            f"Timeout uploading OpenGraph file (request took longer than {bloodhound.TIMEOUT}s)" in message
            for message in messages
        )

    def test_missing_file_returns_false(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        missing = tmp_path / "missing.json"
        auth = _FakeAuthenticator([_FakeResponse(payload={"data": {"id": 7}})])
        assert bloodhound._upload_file(auth, str(missing), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert f"File not found: {missing}" in messages
        assert len(auth.calls) == 1

    def test_unexpected_error_returns_false(self, tmp_path, upload_env):
        from taskhound.output import bloodhound

        path, _ = self._write_og(tmp_path)
        auth = _FakeAuthenticator([_FakeResponse(payload={"data": {}})])
        assert bloodhound._upload_file(auth, str(path), "OpenGraph") is False
        messages = [call.args[0] for call in upload_env.logs.warn.call_args_list]
        assert any("Unexpected error uploading OpenGraph file" in message for message in messages)
