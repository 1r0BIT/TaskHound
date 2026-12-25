"""Fake-DCE tests for taskhound/resolver/backends/lsarpc.py."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from impacket.dcerpc.v5 import lsat
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED
from impacket.dcerpc.v5.rpcrt import DCERPCException

from taskhound.resolver.backends import lsarpc

SID = "S-1-5-21-1-2-3-1104"
DC_IP = "10.0.0.1"
DOMAIN = "CORP"
USERNAME = "admin"
POLICY_HANDLE = object()
PROBE_ACCESS = MAXIMUM_ALLOWED | lsat.POLICY_LOOKUP_NAMES
LOOKUP_LEVEL = lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta


class _FakeDCE:
    def __init__(self, connect_error=None, bind_error=None):
        self.connected = 0
        self.bound = []
        self.disconnected = 0
        self.connect_error = connect_error
        self.bind_error = bind_error

    def connect(self):
        if self.connect_error:
            raise self.connect_error
        self.connected += 1

    def bind(self, uuid):
        if self.bind_error:
            raise self.bind_error
        self.bound.append(uuid)

    def disconnect(self):
        self.disconnected += 1


class _FakeTransport:
    """Stand-in for SMBTransport and DCERPCTransportFactory() results."""

    def __init__(self, dce):
        self.dce = dce
        self.credentials = None
        self.kerberos_calls = []

    def get_dce_rpc(self):
        return self.dce

    def set_credentials(self, **kwargs):
        self.credentials = kwargs

    def set_kerberos(self, flag, **kwargs):
        self.kerberos_calls.append((flag, kwargs.get("kdcHost")))


class _FakeSMBConnection:
    def getRemoteName(self):
        return "TARGET"

    def getRemoteHost(self):
        return "10.0.0.50"


def _lookup_response(name="alice", domain_index=0, domains=("CORP",)):
    return {
        "TranslatedNames": {"Names": [{"DomainIndex": domain_index, "Name": name}]},
        "ReferencedDomains": {"Domains": [{"Name": domain} for domain in domains]},
    }


def _empty_lookup_response():
    return {"TranslatedNames": {"Names": []}, "ReferencedDomains": {"Domains": []}}


@pytest.fixture
def rpc_mocks():
    """Patch impacket symbols where lsarpc imports them inside each function."""
    with patch("impacket.dcerpc.v5.transport.SMBTransport") as smb_transport, \
         patch("impacket.dcerpc.v5.transport.DCERPCTransportFactory") as dc_transport, \
         patch("impacket.dcerpc.v5.lsad.hLsarOpenPolicy2") as open_policy, \
         patch("impacket.dcerpc.v5.lsad.hLsarClose") as close_policy, \
         patch("impacket.dcerpc.v5.lsat.hLsarLookupSids") as lookup_sids, \
         patch("taskhound.resolver.backends.lsarpc.debug") as debug, \
         patch("taskhound.resolver.backends.lsarpc.info") as info:
        open_policy.return_value = {"PolicyHandle": POLICY_HANDLE}
        yield SimpleNamespace(
            smb_transport=smb_transport,
            dc_transport=dc_transport,
            open_policy=open_policy,
            close_policy=close_policy,
            lookup_sids=lookup_sids,
            debug=debug,
            info=info,
        )


def _setup_smb(rpc_mocks, lookup=None, dce=None):
    dce = dce or _FakeDCE()
    transport = _FakeTransport(dce)
    rpc_mocks.smb_transport.return_value = transport
    rpc_mocks.lookup_sids.return_value = lookup or _lookup_response()
    return dce, transport


def _setup_dc(rpc_mocks, lookup=None, dce=None):
    dce = dce or _FakeDCE()
    transport = _FakeTransport(dce)
    rpc_mocks.dc_transport.return_value = transport
    rpc_mocks.lookup_sids.return_value = lookup or _lookup_response(name="bob")
    return dce, transport


class TestResolveSidViaSmb:
    @pytest.mark.parametrize("connection", [None, "", False])
    def test_returns_none_without_smb_connection(self, rpc_mocks, connection):
        assert lsarpc.resolve_sid_via_smb(SID, connection) is None
        rpc_mocks.smb_transport.assert_not_called()

    def test_success_resolves_domain_qualified_name(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        smb = _FakeSMBConnection()

        result = lsarpc.resolve_sid_via_smb(SID, smb)

        assert result == "CORP\\alice"
        rpc_mocks.smb_transport.assert_called_once_with(
            "TARGET", "10.0.0.50", filename=r"\lsarpc", smb_connection=smb
        )
        assert dce.connected == 1
        assert dce.bound == [lsat.MSRPC_UUID_LSAT]
        rpc_mocks.open_policy.assert_called_once_with(dce, PROBE_ACCESS)
        rpc_mocks.lookup_sids.assert_called_once_with(
            dce, POLICY_HANDLE, [SID], LOOKUP_LEVEL
        )
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.info.assert_called_once_with(
            f"Resolved SID {SID} to CORP\\alice via SMB/LSARPC"
        )

    @pytest.mark.parametrize(
        "lookup",
        [
            _lookup_response(domain_index=-1),
            _lookup_response(domain_index=5),
            _lookup_response(domains=("",)),
        ],
    )
    def test_success_without_domain_returns_bare_name(self, rpc_mocks, lookup):
        dce, _ = _setup_smb(rpc_mocks, lookup)

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) == "alice"
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)

    def test_empty_lookup_result_returns_none_and_disconnects(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks, _empty_lookup_response())

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.info.assert_not_called()

    def test_dcerpc_lookup_failure_closes_and_disconnects(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        rpc_mocks.lookup_sids.side_effect = DCERPCException("STATUS_NONE_MAPPED")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call(f"LSARPC lookup failed for {SID}: STATUS_NONE_MAPPED")

    def test_close_failure_does_not_break_successful_lookup(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        rpc_mocks.close_policy.side_effect = RuntimeError("close failed")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) == "CORP\\alice"
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)

    def test_close_failure_swallowed_on_failure_path(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        rpc_mocks.close_policy.side_effect = RuntimeError("close failed")
        rpc_mocks.lookup_sids.side_effect = DCERPCException("boom")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        assert dce.disconnected == 1

    def test_unexpected_lookup_error_returns_none_after_close(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        rpc_mocks.lookup_sids.side_effect = RuntimeError("unexpected")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call("SMB SID resolution failed: unexpected")

    def test_transport_creation_failure_returns_none(self, rpc_mocks):
        rpc_mocks.smb_transport.side_effect = RuntimeError("pipe unavailable")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.open_policy.assert_not_called()
        rpc_mocks.debug.assert_any_call("SMB SID resolution failed: pipe unavailable")

    def test_bind_failure_returns_none(self, rpc_mocks):
        dce = _FakeDCE(bind_error=DCERPCException("access denied"))
        _setup_smb(rpc_mocks, dce=dce)

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.open_policy.assert_not_called()
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call("SMB SID resolution failed: access denied")

    def test_open_policy_failure_returns_none(self, rpc_mocks):
        dce, _ = _setup_smb(rpc_mocks)
        rpc_mocks.open_policy.side_effect = DCERPCException("access denied")

        assert lsarpc.resolve_sid_via_smb(SID, _FakeSMBConnection()) is None
        rpc_mocks.lookup_sids.assert_not_called()
        rpc_mocks.close_policy.assert_not_called()
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call("SMB SID resolution failed: access denied")


class TestResolveSidViaDcLsarpc:
    @pytest.mark.parametrize(
        ("dc_ip", "username"),
        [("", USERNAME), (DC_IP, ""), ("", "")],
    )
    def test_requires_dc_ip_and_username(self, rpc_mocks, dc_ip, username):
        result = lsarpc.resolve_sid_via_dc_lsarpc(SID, dc_ip, DOMAIN, username, password="pw")
        assert result is None
        rpc_mocks.dc_transport.assert_not_called()

    def test_password_success_uses_named_pipe_binding(self, rpc_mocks):
        dce, transport = _setup_dc(rpc_mocks)

        result = lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="secret"
        )

        assert result == "CORP\\bob"
        rpc_mocks.dc_transport.assert_called_once_with(r"ncacn_np:10.0.0.1[\pipe\lsarpc]")
        assert transport.credentials == {
            "username": USERNAME,
            "password": "secret",
            "domain": DOMAIN,
            "lmhash": "",
            "nthash": "",
            "aesKey": "",
        }
        assert transport.kerberos_calls == []
        assert dce.connected == 1
        assert dce.bound == [lsat.MSRPC_UUID_LSAT]
        rpc_mocks.open_policy.assert_called_once_with(dce, PROBE_ACCESS)
        rpc_mocks.lookup_sids.assert_called_once_with(
            dce, POLICY_HANDLE, [SID], LOOKUP_LEVEL
        )
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.info.assert_called_once_with(
            f"Resolved SID {SID} to CORP\\bob via DC LSARPC ({DC_IP})"
        )

    def test_hashes_with_colon_are_split(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)
        lm = "a" * 32
        nt = "b" * 32

        result = lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="ignored", hashes=f"{lm}:{nt}"
        )

        assert result == "CORP\\bob"
        assert transport.credentials["password"] == ""
        assert transport.credentials["lmhash"] == lm
        assert transport.credentials["nthash"] == nt

    def test_nt_only_hash_is_used(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)
        nt = "c" * 32

        result = lsarpc.resolve_sid_via_dc_lsarpc(SID, DC_IP, DOMAIN, USERNAME, hashes=nt)

        assert result == "CORP\\bob"
        assert transport.credentials["password"] == ""
        assert transport.credentials["lmhash"] == ""
        assert transport.credentials["nthash"] == nt

    def test_password_in_lm_nt_hash_format_is_parsed(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)
        lm = "d" * 32
        nt = "e" * 32

        result = lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password=f"{lm}:{nt}"
        )

        assert result == "CORP\\bob"
        assert transport.credentials["password"] == ""
        assert transport.credentials["lmhash"] == lm
        assert transport.credentials["nthash"] == nt

    def test_colon_password_of_other_length_is_kept_verbatim(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)
        password = "abc:def"

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password=password
        ) == "CORP\\bob"
        assert transport.credentials["password"] == password
        assert transport.credentials["lmhash"] == ""
        assert transport.credentials["nthash"] == ""

    def test_kerberos_flag_enables_kerberos_on_transport(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw", kerberos=True
        ) == "CORP\\bob"
        assert transport.kerberos_calls == [(True, DC_IP)]

    def test_aes_key_enables_kerberos_and_forwards_key(self, rpc_mocks):
        _, transport = _setup_dc(rpc_mocks)

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw", aes_key="00112233"
        ) == "CORP\\bob"
        assert transport.kerberos_calls == [(True, DC_IP)]
        assert transport.credentials["aesKey"] == "00112233"

    @pytest.mark.parametrize(
        "lookup",
        [
            _lookup_response(name="bob", domain_index=-1),
            _lookup_response(name="bob", domain_index=3),
            _lookup_response(name="bob", domains=("",)),
        ],
    )
    def test_domainless_result_returns_bare_name_and_cleans_up(self, rpc_mocks, lookup):
        dce, _ = _setup_dc(rpc_mocks, lookup)

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) == "bob"
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1

    def test_empty_names_returns_none_and_cleans_up(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks, _empty_lookup_response())

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.info.assert_not_called()

    def test_none_mapped_debug_and_cleanup(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.lookup_sids.side_effect = DCERPCException("STATUS_NONE_MAPPED")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.debug.assert_any_call(f"DC LSARPC: SID {SID} not found (STATUS_NONE_MAPPED)")
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1

    def test_other_dcerpc_exception_debug_and_cleanup(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.lookup_sids.side_effect = DCERPCException("rpc_s_access_denied")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.debug.assert_any_call(
            f"DC LSARPC lookup failed for {SID}: rpc_s_access_denied"
        )
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1

    def test_close_failure_swallowed_on_failure_path(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.close_policy.side_effect = RuntimeError("close failed")
        rpc_mocks.lookup_sids.side_effect = DCERPCException("STATUS_NONE_MAPPED")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        assert dce.disconnected == 1

    def test_close_failure_does_not_break_successful_lookup(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.close_policy.side_effect = RuntimeError("close failed")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) == "CORP\\bob"
        assert dce.disconnected == 1

    def test_transport_factory_failure_returns_none(self, rpc_mocks):
        rpc_mocks.dc_transport.side_effect = RuntimeError("no route to host")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.debug.assert_any_call(
            f"DC LSARPC resolution failed for {SID}: no route to host"
        )

    def test_open_policy_failure_returns_none(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.open_policy.side_effect = DCERPCException("access denied")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.lookup_sids.assert_not_called()
        rpc_mocks.close_policy.assert_not_called()
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call(
            f"DC LSARPC resolution failed for {SID}: access denied"
        )

    def test_unexpected_lookup_error_returns_none_and_disconnects(self, rpc_mocks):
        dce, _ = _setup_dc(rpc_mocks)
        rpc_mocks.lookup_sids.side_effect = RuntimeError("unexpected")

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.close_policy.assert_called_once_with(dce, POLICY_HANDLE)
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call(
            f"DC LSARPC resolution failed for {SID}: unexpected"
        )

    def test_bind_failure_returns_none_and_disconnects(self, rpc_mocks):
        dce = _FakeDCE(bind_error=DCERPCException("access denied"))
        _setup_dc(rpc_mocks, dce=dce)

        assert lsarpc.resolve_sid_via_dc_lsarpc(
            SID, DC_IP, DOMAIN, USERNAME, password="pw"
        ) is None
        rpc_mocks.open_policy.assert_not_called()
        assert dce.disconnected == 1
        rpc_mocks.debug.assert_any_call(
            f"DC LSARPC resolution failed for {SID}: access denied"
        )
