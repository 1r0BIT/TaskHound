"""
Tests for LAPS decryption module.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from taskhound.laps.decryption import (
    LAPSDecryptionContext,
    _get_group_key_envelope,
    decrypt_laps_password,
)
from taskhound.laps.exceptions import LAPSError


class TestLAPSDecryptionContextInit:
    """Tests for LAPSDecryptionContext dataclass"""

    def test_basic_creation(self):
        """Should create context with required fields"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin"
        )

        assert ctx.domain == "DOMAIN.LAB"
        assert ctx.username == "admin"
        assert ctx.password is None

    def test_creation_with_password(self):
        """Should create context with password"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin",
            password="P@ssw0rd!"
        )

        assert ctx.password == "P@ssw0rd!"

    def test_creation_with_hashes(self):
        """Should create context with NTLM hashes"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin",
            lmhash="aad3b435b51404eeaad3b435b51404ee",
            nthash="31d6cfe0d16ae931b73c59d7e0c089c0"
        )

        assert ctx.lmhash == "aad3b435b51404eeaad3b435b51404ee"
        assert ctx.nthash == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_creation_with_kerberos(self):
        """Should create context with Kerberos enabled"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin",
            kerberos=True,
            kdc_host="dc01.domain.lab"
        )

        assert ctx.kerberos is True
        assert ctx.kdc_host == "dc01.domain.lab"

    def test_defaults(self):
        """Should have correct default values"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin"
        )

        assert ctx.lmhash == ""
        assert ctx.nthash == ""
        assert ctx.kerberos is False
        assert ctx.kdc_host is None
        assert ctx.dns_server is None

    def test_gke_cache_initialized(self):
        """Should initialize empty GKE cache"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin"
        )

        assert ctx._gke_cache == {}


class TestLAPSDecryptionContextFromCredentials:
    """Tests for from_credentials factory method"""

    def test_basic_creation(self):
        """Should create context from basic credentials"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            password="P@ssw0rd!"
        )

        assert ctx.domain == "DOMAIN.LAB"
        assert ctx.username == "admin"
        assert ctx.password == "P@ssw0rd!"

    def test_parses_lm_nt_hashes(self):
        """Should parse LM:NT hash format"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            hashes="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        )

        assert ctx.lmhash == "aad3b435b51404eeaad3b435b51404ee"
        assert ctx.nthash == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_parses_nt_hash_only(self):
        """Should parse NT hash only"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            hashes="31d6cfe0d16ae931b73c59d7e0c089c0"
        )

        assert ctx.lmhash == ""
        assert ctx.nthash == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_handles_no_hashes(self):
        """Should handle None hashes"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            password="P@ssw0rd!",
            hashes=None
        )

        assert ctx.lmhash == ""
        assert ctx.nthash == ""

    def test_with_kerberos(self):
        """Should set Kerberos options"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            password="P@ssw0rd!",
            kerberos=True,
            kdc_host="dc01.domain.lab"
        )

        assert ctx.kerberos is True
        assert ctx.kdc_host == "dc01.domain.lab"

    def test_with_dns_server(self):
        """Should set DNS server"""
        ctx = LAPSDecryptionContext.from_credentials(
            domain="DOMAIN.LAB",
            username="admin",
            password="P@ssw0rd!",
            dns_server="192.168.1.1"
        )

        assert ctx.dns_server == "192.168.1.1"


class TestLAPSDecryptionContextCaching:
    """Tests for GKE cache functionality"""

    def test_cache_starts_empty(self):
        """Should start with empty cache"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin"
        )

        assert len(ctx._gke_cache) == 0

    def test_cache_can_store_values(self):
        """Should be able to store values in cache"""
        ctx = LAPSDecryptionContext(
            domain="DOMAIN.LAB",
            username="admin"
        )

        key = b"test_key_id"
        value = {"test": "data"}
        ctx._gke_cache[key] = value

        assert ctx._gke_cache[key] == value

    def test_separate_instances_have_separate_caches(self):
        """Each context instance should have its own cache"""
        ctx1 = LAPSDecryptionContext(
            domain="DOMAIN1.LAB",
            username="admin1"
        )
        ctx2 = LAPSDecryptionContext(
            domain="DOMAIN2.LAB",
            username="admin2"
        )

        ctx1._gke_cache[b"key1"] = "value1"

        assert b"key1" not in ctx2._gke_cache


class TestDecryptLapsPasswordDoesNotLogSecrets:
    """Debug output must never include the decrypted password or KEK/CEK bytes."""

    def test_logs_metadata_without_password_or_key_material(self):
        password = "S3cretLAPS!"
        kek = b"\xab" * 16
        cek = b"\xcd" * 16
        gke = object()

        # pyasn1 decoding is mocked; decode() returns these values in order.
        parsed_cms = {"content": b"enveloped"}
        kek_identifier = {
            "keyIdentifier": b"kid",
            "other": {"keyAttr": b"attr"},
        }
        kek_recipient_info = {"kekid": kek_identifier, "encryptedKey": b"wrapped"}
        parsed_enveloped = {
            "recipientInfos": [{"kekri": kek_recipient_info}],
            "encryptedContentInfo": {
                "contentEncryptionAlgorithm": {"parameters": b"iv-params"}
            },
        }
        sid_obj = MagicMock()
        sid_obj.asOctets.return_value = b"CORP\\Administrator"
        tmp = {"field-1": [[[None, sid_obj]]]}
        plaintext = (
            json.dumps({"n": "LocalAdmin", "p": password, "t": "00"}).encode("utf-16-le")
            + b"\x00" * 18
        )

        ctx = LAPSDecryptionContext(domain="CORP.LAB", username="admin")
        with (
            patch("taskhound.laps.decryption.EncryptedPasswordBlob", return_value={"Blob": b"cms"}),
            patch(
                "taskhound.laps.decryption.decoder.decode",
                side_effect=[
                    (parsed_cms, b""),
                    (parsed_enveloped, b""),
                    (tmp, b""),
                    ([b"\x00" * 16], b""),
                ],
            ),
            patch(
                "taskhound.laps.decryption.KeyIdentifier",
                return_value={"RootKeyId": 7, "L0Index": 0, "L1Index": 0, "L2Index": 0},
            ),
            patch("taskhound.laps.decryption.create_sd", return_value=b"sd"),
            patch("taskhound.laps.decryption._get_group_key_envelope", return_value=gke),
            patch("taskhound.laps.decryption.compute_kek", return_value=kek),
            patch("taskhound.laps.decryption.unwrap_cek", return_value=cek),
            patch("taskhound.laps.decryption.decrypt_plaintext", return_value=plaintext),
            patch("taskhound.laps.decryption.debug") as mock_debug,
        ):
            result = decrypt_laps_password(b"\x30\x82encrypted", ctx)

        assert result == (password, "LocalAdmin")
        messages = [str(call.args[0]) for call in mock_debug.call_args_list]
        logged = "\n".join(messages)
        assert password not in logged
        assert kek.hex()[:32] not in logged
        assert cek.hex()[:32] not in logged
        assert any("payload fields" in message for message in messages)


class TestGroupKeyEnvelopeCleanup:
    """MS-GKDI RPC connections must always be disconnected."""

    @staticmethod
    def _key_id() -> dict:
        return {"RootKeyId": 7, "L0Index": 0, "L1Index": 0, "L2Index": 0}

    @staticmethod
    def _context() -> LAPSDecryptionContext:
        return LAPSDecryptionContext.from_credentials(
            domain="CORP.LAB", username="admin", aes_key="ab" * 16
        )

    def test_connection_disconnected_on_success_and_aes_key_forwarded(self):
        dce = MagicMock()
        rpc_transport = MagicMock()
        rpc_transport.get_dce_rpc.return_value = dce
        gke = MagicMock()
        gke.__getitem__.return_value = 7

        with (
            patch("taskhound.laps.decryption.hept_map", return_value="ncacn_ip_tcp:dc01"),
            patch(
                "taskhound.laps.decryption.transport.DCERPCTransportFactory",
                return_value=rpc_transport,
            ),
            patch("taskhound.laps.decryption.GkdiGetKey", return_value={"pbbOut": [b"gke"]}),
            patch("taskhound.laps.decryption.GroupKeyEnvelope", return_value=gke),
        ):
            result = _get_group_key_envelope(self._context(), b"sd", self._key_id())

        assert result is gke
        dce.disconnect.assert_called_once()
        assert rpc_transport.set_credentials.call_args.kwargs["aesKey"] == "ab" * 16
        rpc_transport.set_kerberos.assert_called_once_with(True, kdcHost=None)

    def test_connection_disconnected_on_failure(self):
        dce = MagicMock()
        dce.bind.side_effect = Exception("bind failed")
        rpc_transport = MagicMock()
        rpc_transport.get_dce_rpc.return_value = dce

        with (
            patch("taskhound.laps.decryption.hept_map", return_value="ncacn_ip_tcp:dc01"),
            patch(
                "taskhound.laps.decryption.transport.DCERPCTransportFactory",
                return_value=rpc_transport,
            ),
            pytest.raises(LAPSError),
        ):
            _get_group_key_envelope(self._context(), b"sd", self._key_id())

        dce.disconnect.assert_called_once()
