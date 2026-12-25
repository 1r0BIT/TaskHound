"""Tests for Credential Guard remote registry detection."""

from unittest.mock import MagicMock, patch

import pytest
from impacket.dcerpc.v5.rpcrt import DCERPCException

from taskhound.smb.credguard import (
    RemoteRegistryOps,
    check_credential_guard,
    check_credential_guard_with_remote_ops,
)


@pytest.fixture
def registry_mocks():
    with patch("taskhound.smb.credguard.transport") as mock_transport, \
         patch("taskhound.smb.credguard.scmr") as mock_scmr, \
         patch("taskhound.smb.credguard.rrp") as mock_rrp:
        mock_scm_dce = MagicMock()
        mock_rrp_dce = MagicMock()

        def transport_factory(binding):
            mock = MagicMock()
            if "svcctl" in binding:
                mock.get_dce_rpc.return_value = mock_scm_dce
            else:
                mock.get_dce_rpc.return_value = mock_rrp_dce
            return mock

        mock_transport.DCERPCTransportFactory.side_effect = transport_factory

        mock_scmr.hROpenSCManagerW.return_value = {"lpScHandle": MagicMock()}
        mock_scmr.hROpenServiceW.return_value = {"lpServiceHandle": MagicMock()}
        mock_scmr.hRQueryServiceStatus.return_value = {
            "lpServiceStatus": {"dwCurrentState": 4}  # SERVICE_RUNNING
        }
        mock_scmr.SERVICE_RUNNING = 4
        mock_scmr.SERVICE_STOPPED = 1
        mock_scmr.SERVICE_CONTROL_STOP = 0x1
        mock_scmr.MSRPC_UUID_SCMR = "uuid-scmr"

        mock_rrp.MSRPC_UUID_RRP = "uuid-rrp"
        mock_rrp.KEY_READ = 0x20019
        mock_rrp.hOpenLocalMachine.return_value = {"phKey": MagicMock()}
        mock_rrp.hBaseRegOpenKey.return_value = {"phkResult": MagicMock()}

        yield {
            "transport": mock_transport,
            "scmr": mock_scmr,
            "rrp": mock_rrp,
        }


def _set_values(mock_rrp, values: dict):
    def query(dce, key_handle, value_name):
        if value_name in values:
            value = values[value_name]
            if isinstance(value, Exception):
                raise value
            return (4, value)
        raise DCERPCException()

    mock_rrp.hBaseRegQueryValue.side_effect = query


class TestCheckCredentialGuard:
    def test_detects_lsa_cfg_flags_lock_values(self, registry_mocks):
        _set_values(registry_mocks["rrp"], {"LsaCfgFlags": 1})
        assert check_credential_guard(MagicMock(), "SRV25") is True

    def test_detects_lsa_cfg_flags_without_lock(self, registry_mocks):
        _set_values(registry_mocks["rrp"], {"LsaCfgFlags": 2})
        assert check_credential_guard(MagicMock(), "SRV25") is True

    def test_detects_legacy_isolated_user_mode(self, registry_mocks):
        _set_values(registry_mocks["rrp"], {"LsaCfgFlags": 0, "IsolatedUserMode": 1})
        assert check_credential_guard(MagicMock(), "SRV25") is True

    def test_detects_server_2025_default_enablement(self, registry_mocks):
        """Windows 11 22H2 / Server 2025 default-on sets LsaCfgFlagsDefault."""
        _set_values(registry_mocks["rrp"], {"LsaCfgFlags": None, "LsaCfgFlagsDefault": 2})
        assert check_credential_guard(MagicMock(), "SRV25") is True

    def test_detects_deviceguard_scenario_enabled(self, registry_mocks):
        _set_values(
            registry_mocks["rrp"],
            {"LsaCfgFlags": 0, "IsolatedUserMode": 0, "LsaCfgFlagsDefault": 0, "Enabled": 1},
        )
        assert check_credential_guard(MagicMock(), "SRV25") is True

    def test_disabled_when_all_values_zero_or_missing(self, registry_mocks):
        _set_values(
            registry_mocks["rrp"],
            {"LsaCfgFlags": 0, "IsolatedUserMode": 0, "LsaCfgFlagsDefault": 0, "Enabled": 0},
        )
        assert check_credential_guard(MagicMock(), "SRV16") is False

        _set_values(registry_mocks["rrp"], {})
        assert check_credential_guard(MagicMock(), "SRV16") is False

    def test_connection_error_returns_none(self, registry_mocks):
        registry_mocks["transport"].DCERPCTransportFactory.side_effect = Exception("Connection failed")
        assert check_credential_guard(MagicMock(), "SRV25") is None

    def test_registry_open_error_returns_none(self, registry_mocks):
        registry_mocks["rrp"].hOpenLocalMachine.side_effect = Exception("Access denied")
        assert check_credential_guard(MagicMock(), "SRV25") is None


class TestRemoteRegistryOps:
    def test_starts_stopped_service_and_restores(self, registry_mocks):
        scmr = registry_mocks["scmr"]
        scmr.hRQueryServiceStatus.return_value = {"lpServiceStatus": {"dwCurrentState": 1}}
        scmr.hRQueryServiceConfigW.return_value = {"lpServiceConfig": {"dwStartType": 0x3}}

        ops = RemoteRegistryOps(MagicMock(), "SRV25")
        ops.enable_registry()
        assert ops._should_stop is True
        scmr.hRStartServiceW.assert_called_once()

        ops.finish()
        scmr.hRControlService.assert_called_once()

    def test_enables_disabled_service_and_restores_disabled(self, registry_mocks):
        scmr = registry_mocks["scmr"]
        scmr.hRQueryServiceStatus.return_value = {"lpServiceStatus": {"dwCurrentState": 1}}
        scmr.hRQueryServiceConfigW.return_value = {"lpServiceConfig": {"dwStartType": 0x4}}

        ops = RemoteRegistryOps(MagicMock(), "SRV25")
        ops.enable_registry()
        ops.finish()
        assert scmr.hRChangeServiceConfigW.call_count == 2

    def test_stop_failure_still_restores_disabled_start_type(self, registry_mocks):
        """If stopping the service raises, SERVICE_DISABLED must still be restored."""
        scmr = registry_mocks["scmr"]
        scmr.hRQueryServiceStatus.return_value = {"lpServiceStatus": {"dwCurrentState": 1}}
        scmr.hRQueryServiceConfigW.return_value = {"lpServiceConfig": {"dwStartType": 0x4}}
        scmr.hRControlService.side_effect = Exception("service already stopped")

        ops = RemoteRegistryOps(MagicMock(), "SRV25")
        ops.enable_registry()
        ops.finish()

        # Enable (DEMAND_START) + restore (DISABLED)
        assert scmr.hRChangeServiceConfigW.call_count == 2
        assert scmr.hRChangeServiceConfigW.call_args.kwargs["dwStartType"] == 0x4

    def test_does_not_stop_already_running_service(self, registry_mocks):
        scmr = registry_mocks["scmr"]
        ops = RemoteRegistryOps(MagicMock(), "SRV25")
        ops.enable_registry()
        ops.finish()
        scmr.hRControlService.assert_not_called()


class TestCheckCredentialGuardWithRemoteOps:
    def test_detects_server_2025_values(self):
        class FakeOps:
            def retrieveSubKey(self, key, value):
                values = {
                    ("SYSTEM\\CurrentControlSet\\Control\\Lsa", "LsaCfgFlagsDefault"): (4, 2),
                }
                if (key, value) in values:
                    return values[(key, value)]
                raise DCERPCException()

        assert check_credential_guard_with_remote_ops(FakeOps()) is True

    def test_detects_deviceguard_scenario(self):
        class FakeOps:
            def retrieveSubKey(self, key, value):
                if key.endswith("CredentialGuard") and value == "Enabled":
                    return (4, 1)
                return (4, 0)

        assert check_credential_guard_with_remote_ops(FakeOps()) is True

    def test_returns_false_when_disabled(self):
        class FakeOps:
            def retrieveSubKey(self, key, value):
                return (4, 0)

        assert check_credential_guard_with_remote_ops(FakeOps()) is False

    def test_returns_none_when_all_probes_fail(self):
        """Every registry probe failing (access denied/broken pipe) is unknown, not False."""
        class FakeOps:
            def retrieveSubKey(self, key, value):
                raise DCERPCException()

        assert check_credential_guard_with_remote_ops(FakeOps()) is None

    def test_returns_false_when_lsa_zero_and_scenario_key_missing(self):
        """An affirmative zero value with a missing scenario key is False (not unknown)."""
        class FakeOps:
            def retrieveSubKey(self, key, value):
                if key.endswith("CredentialGuard"):
                    raise DCERPCException()
                return (4, 0)

        assert check_credential_guard_with_remote_ops(FakeOps()) is False
