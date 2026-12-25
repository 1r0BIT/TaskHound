# Remote registry helpers for Credential Guard detection
#
# Checks whether Credential Guard is active on a remote Windows host via
# Remote Registry. Uses impacket's scmr and rrp modules and restores the
# RemoteRegistry service to its original state afterward.
#
# Returns:
#   True  - Credential Guard is enabled/running (stored Task Scheduler
#           passwords in Credential Manager are LSAISO-protected and cannot
#           be decrypted offline via DPAPI)
#   False - Credential Guard is NOT detected (DPAPI extraction may work)
#   None  - Unable to check (insufficient permissions or other failure)

import contextlib
import time

from impacket.dcerpc.v5 import rrp, scmr, transport
from impacket.dcerpc.v5.rpcrt import DCERPCException

from ..utils.logging import debug as log_debug
from .svcctl import _close_dce_pipe


class RemoteRegistryOps:
    """
    Manages Remote Registry service lifecycle for registry operations.
    Follows Impacket's RemoteOperations pattern from secretsdump.py/reg.py.
    """

    SERVICE_NAME = "RemoteRegistry"
    WINREG_BINDING = r"ncacn_np:445[\pipe\winreg]"
    SVCCTL_BINDING = r"ncacn_np:445[\pipe\svcctl]"

    def __init__(self, smb_conn, host):
        self._smb_conn = smb_conn
        self._host = host

        # SCM/service state
        self._scmr = None
        self._sc_manager_handle = None
        self._service_handle = None
        self._should_stop = False  # True if we started service that was stopped
        self._disabled = False  # True if we enabled service that was disabled

        # WinReg state
        self._rrp = None

    def _connect_svc_ctl(self):
        """Connect to the Service Control Manager via \\pipe\\svcctl"""
        rpc = transport.DCERPCTransportFactory(self.SVCCTL_BINDING)
        rpc.set_smb_connection(self._smb_conn)
        self._scmr = rpc.get_dce_rpc()
        self._scmr.connect()
        self._scmr.bind(scmr.MSRPC_UUID_SCMR)
        log_debug(f"{self._host}: CredGuard - connected to SCM (\\pipe\\svcctl)")

    def _connect_win_reg(self):
        """Connect to the Remote Registry via \\pipe\\winreg"""
        rpc = transport.DCERPCTransportFactory(self.WINREG_BINDING)
        rpc.set_smb_connection(self._smb_conn)
        self._rrp = rpc.get_dce_rpc()
        self._rrp.connect()
        self._rrp.bind(rrp.MSRPC_UUID_RRP)
        log_debug(f"{self._host}: CredGuard - connected to Remote Registry (\\pipe\\winreg)")

    def _check_service_status(self):
        """
        Check RemoteRegistry service status, enable/start if needed.
        Tracks original state to restore later.
        """
        # Open SC Manager
        ans = scmr.hROpenSCManagerW(self._scmr)
        self._sc_manager_handle = ans["lpScHandle"]

        # Open RemoteRegistry service
        ans = scmr.hROpenServiceW(
            self._scmr,
            self._sc_manager_handle,
            self.SERVICE_NAME + "\x00",
            scmr.SERVICE_START
            | scmr.SERVICE_STOP
            | scmr.SERVICE_CHANGE_CONFIG
            | scmr.SERVICE_QUERY_CONFIG
            | scmr.SERVICE_QUERY_STATUS,
        )
        self._service_handle = ans["lpServiceHandle"]

        # Check current status
        ans = scmr.hRQueryServiceStatus(self._scmr, self._service_handle)
        state = ans["lpServiceStatus"]["dwCurrentState"]

        if state == scmr.SERVICE_STOPPED:
            log_debug(f"{self._host}: CredGuard - RemoteRegistry service is stopped")
            self._should_stop = True

            # Check if disabled
            ans = scmr.hRQueryServiceConfigW(self._scmr, self._service_handle)
            if ans["lpServiceConfig"]["dwStartType"] == 0x4:  # SERVICE_DISABLED
                log_debug(f"{self._host}: CredGuard - RemoteRegistry is disabled, enabling it")
                self._disabled = True
                scmr.hRChangeServiceConfigW(self._scmr, self._service_handle, dwStartType=0x3)  # SERVICE_DEMAND_START

            log_debug(f"{self._host}: CredGuard - starting RemoteRegistry service")
            scmr.hRStartServiceW(self._scmr, self._service_handle)
            time.sleep(1)  # Give service time to start

        elif state == scmr.SERVICE_RUNNING:
            log_debug(f"{self._host}: CredGuard - RemoteRegistry service already running")
            self._should_stop = False
        else:
            raise Exception(f"Unknown RemoteRegistry service state: 0x{state:x}")

    def _restore(self):
        """Restore RemoteRegistry service to original state"""
        # Stop and disable are independent: a stop failure (e.g. service
        # already stopped or RPC error) must not leave the service enabled.
        if self._should_stop and self._service_handle:
            try:
                log_debug(f"{self._host}: CredGuard - stopping RemoteRegistry service")
                scmr.hRControlService(self._scmr, self._service_handle, scmr.SERVICE_CONTROL_STOP)
            except Exception as e:
                log_debug(f"{self._host}: CredGuard - error stopping service: {e}")

        if self._disabled and self._service_handle:
            try:
                log_debug(f"{self._host}: CredGuard - disabling RemoteRegistry service")
                scmr.hRChangeServiceConfigW(self._scmr, self._service_handle, dwStartType=0x4)  # SERVICE_DISABLED
            except Exception as e:
                log_debug(f"{self._host}: CredGuard - error disabling service: {e}")

    def enable_registry(self):
        """Enable remote registry access (start service if needed)"""
        self._connect_svc_ctl()
        self._check_service_status()
        self._connect_win_reg()

    def get_rrp(self):
        """Get the RRP DCE connection for registry operations"""
        return self._rrp

    def finish(self):
        """Cleanup: restore service state, close pipe handles."""
        self._restore()
        if self._rrp is not None:
            with contextlib.suppress(Exception):
                _close_dce_pipe(self._rrp)
        if self._scmr is not None:
            with contextlib.suppress(Exception):
                _close_dce_pipe(self._scmr)


# Registry values that indicate Credential Guard is active. These cover:
# - Explicit policy: LsaCfgFlags (1=UEFI lock, 2=without lock)
# - Legacy explicit enablement: IsolatedUserMode=1
# - Windows 11 22H2 / Server 2025 default enablement: LsaCfgFlagsDefault
# - DeviceGuard scenario: CredentialGuard\Enabled (1 or 2)
_CREDENTIAL_GUARD_VALUE_NAMES = (
    "LsaCfgFlags",
    "IsolatedUserMode",
    "LsaCfgFlagsDefault",
)
_DEVICEGUARD_SCENARIO_KEY = r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard"


def _is_enabled_value(value) -> bool:
    """Interpret DWORD credential-guard enable values (1=UEFI lock, 2=unlocked)."""
    try:
        return int(value) in (1, 2)
    except (TypeError, ValueError):
        return False


def _read_dword_reg_value(dce, key_handle, value_name: str):
    """Read a DWORD registry value, returning None if it does not exist."""
    try:
        _, value = rrp.hBaseRegQueryValue(dce, key_handle, value_name)
        return value
    except DCERPCException:
        return None


def check_credential_guard(smb_conn, host) -> bool | None:
    """
    Check if Credential Guard is active on a remote Windows host.

    Checks:
    - HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LsaCfgFlags (1/2)
    - HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\IsolatedUserMode (1)
    - HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LsaCfgFlagsDefault (1/2)
    - HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard\\Enabled (1/2)

    Automatically starts the RemoteRegistry service if stopped/disabled,
    and restores it to the original state afterward.

    Returns:
        True: Credential Guard is enabled
        False: Credential Guard is NOT enabled
        None: Unable to check (insufficient permissions or failure)
    """
    remote_ops = RemoteRegistryOps(smb_conn, host)

    try:
        remote_ops.enable_registry()
        dce = remote_ops.get_rrp()

        # Open HKLM
        reg_handle = rrp.hOpenLocalMachine(dce)["phKey"]
        log_debug(f"{host}: CredGuard check - opened HKLM")

        # Open LSA key
        lsa_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
        ans = rrp.hBaseRegOpenKey(dce, reg_handle, lsa_path, samDesired=rrp.KEY_READ)
        lsa_handle = ans["phkResult"]
        log_debug(f"{host}: CredGuard check - opened {lsa_path}")

        # Core LSA values (explicit policy and default enablement)
        values = {name: _read_dword_reg_value(dce, lsa_handle, name) for name in _CREDENTIAL_GUARD_VALUE_NAMES}
        log_debug(
            f"{host}: CredGuard check - Lsa values: "
            + ", ".join(f"{k}={v}" for k, v in values.items())
        )
        if any(_is_enabled_value(v) for v in values.values()):
            log_debug(f"{host}: CredGuard check - DETECTED via LSA registry values")
            return True

        # DeviceGuard CredentialGuard scenario (Windows 11 22H2 / Server 2025 default-on)
        scenario_enabled = None
        try:
            scenario = rrp.hBaseRegOpenKey(dce, reg_handle, _DEVICEGUARD_SCENARIO_KEY, samDesired=rrp.KEY_READ)
            scenario_handle = scenario["phkResult"]
            scenario_enabled = _read_dword_reg_value(dce, scenario_handle, "Enabled")
            log_debug(f"{host}: CredGuard check - DeviceGuard scenario Enabled = {scenario_enabled}")
            with contextlib.suppress(Exception):
                rrp.hBaseRegCloseKey(dce, scenario_handle)
        except DCERPCException:
            log_debug(f"{host}: CredGuard check - DeviceGuard scenario key not present")

        if _is_enabled_value(scenario_enabled):
            log_debug(f"{host}: CredGuard check - DETECTED via DeviceGuard scenario Enabled={scenario_enabled}")
            return True

        log_debug(
            f"{host}: CredGuard check - NOT detected "
            f"(Lsa values={values}, DeviceGuard scenario Enabled={scenario_enabled})"
        )
        return False

    except Exception as e:
        log_debug(f"{host}: CredGuard check failed: {type(e).__name__}: {e}")
        return None

    finally:
        remote_ops.finish()


def check_credential_guard_with_remote_ops(remote_ops) -> bool | None:
    """Detect Credential Guard using an already-enabled Impacket RemoteOperations.

    Used by the registry-only LSA extraction path so full loot does not start
    and stop RemoteRegistry a second time just to determine host CG status.
    """
    try:
        probed_ok = False
        values = []
        for value_name in _CREDENTIAL_GUARD_VALUE_NAMES:
            try:
                answer = remote_ops.retrieveSubKey(r"SYSTEM\CurrentControlSet\Control\Lsa", value_name)
                value = answer[1] if isinstance(answer, tuple) else answer
                if value is not None:
                    probed_ok = True
            except Exception:
                value = None
            values.append(value)
        if any(_is_enabled_value(v) for v in values):
            return True

        try:
            answer = remote_ops.retrieveSubKey(_DEVICEGUARD_SCENARIO_KEY, "Enabled")
            scenario_enabled = answer[1] if isinstance(answer, tuple) else answer
            if scenario_enabled is not None:
                probed_ok = True
        except Exception:
            scenario_enabled = None
        if _is_enabled_value(scenario_enabled):
            return True
        # Every probe failed (access denied / broken pipe): unknown, not "off".
        return False if probed_ok else None
    except Exception:
        return None
