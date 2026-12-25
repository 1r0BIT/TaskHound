"""Regression tests for local accounts not being promoted to domain Tier-0/PRIV.

Local/virtual principals (``.\\user``, ``NT AUTHORITY\\user``, ``NT SERVICE\\user``,
``BUILTIN\\user``) may share a bare name with a domain account (e.g. ``admin`` or
``Administrator``) in BloodHound data or the LDAP tier0_cache. They must never be
matched against domain privilege data, while a domain-qualified ``CORP\\Administrator``
must still match.
"""

import json
from unittest.mock import patch

import pytest

from taskhound.classification import classify_service, classify_task
from taskhound.models.service import ServiceRow
from taskhound.models.task import TaskRow
from taskhound.parsers.highvalue import HighValueLoader

TIER0_GROUP_SID = "S-1-5-21-1234-5678-9012-512"

LOCAL_ACCOUNTS = [
    ".\\Administrator",
    ".\\admin",
    "NT AUTHORITY\\admin",
    "NT SERVICE\\admin",
    "BUILTIN\\Administrator",
    "IIS APPPOOL\\admin",
]


@pytest.fixture
def hv(tmp_path):
    """Real HighValueLoader with domain ``admin`` / ``administrator`` as Tier-0."""
    data = [
        {
            "SamAccountName": "admin",
            "sid": "S-1-5-21-1234-5678-9012-500",
            "groups": [TIER0_GROUP_SID],
        },
        {
            "SamAccountName": "administrator",
            "sid": "S-1-5-21-1234-5678-9012-501",
            "groups": [TIER0_GROUP_SID],
        },
        {
            "SamAccountName": "svc_sql",
            "sid": "S-1-5-21-1234-5678-9012-1001",
            "groups": [],
            "highvalue": True,
        },
    ]
    path = tmp_path / "hv.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    loader = HighValueLoader(str(path))
    with patch("taskhound.parsers.highvalue.good"):
        assert loader.load() is True
    return loader


def _task_row(runas: str) -> TaskRow:
    return TaskRow(
        host="host.corp.local",
        path="Tasks\\Test",
        runas=runas,
        credentials_hint="stored_credentials",
    )


def _service_row(account: str) -> ServiceRow:
    return ServiceRow(host="host.corp.local", service_name="TestSvc", start_name=account)


class TestTaskClassificationLocalAccounts:
    def test_local_accounts_not_tier0_or_priv(self, hv):
        for account in LOCAL_ACCOUNTS:
            row = _task_row(account)
            result = classify_task(
                row=row,
                meta={},
                runas=account,
                rel_path="Tasks\\Test",
                hv=hv,
                show_unsaved_creds=False,
                include_local=True,
            )
            assert result.task_type == "TASK", account
            assert row.type != "TIER-0", account
            assert row.type != "PRIV", account

    def test_domain_qualified_administrator_still_tier0(self, hv):
        row = _task_row("CORP\\Administrator")
        result = classify_task(
            row=row,
            meta={},
            runas="CORP\\Administrator",
            rel_path="Tasks\\Test",
            hv=hv,
            show_unsaved_creds=False,
            include_local=False,
        )
        assert result.task_type == "TIER-0"
        assert row.type == "TIER-0"

    def test_domain_qualified_upn_still_tier0(self, hv):
        row = _task_row("administrator@corp.local")
        result = classify_task(
            row=row,
            meta={},
            runas="administrator@corp.local",
            rel_path="Tasks\\Test",
            hv=hv,
            show_unsaved_creds=False,
            include_local=False,
        )
        assert result.task_type == "TIER-0"

    def test_domain_qualified_priv_still_priv(self, hv):
        row = _task_row("CORP\\svc_sql")
        result = classify_task(
            row=row,
            meta={},
            runas="CORP\\svc_sql",
            rel_path="Tasks\\Test",
            hv=hv,
            show_unsaved_creds=False,
            include_local=False,
        )
        assert result.task_type == "PRIV"

    def test_local_priv_name_not_priv(self, hv):
        row = _task_row(".\\svc_sql")
        result = classify_task(
            row=row,
            meta={},
            runas=".\\svc_sql",
            rel_path="Tasks\\Test",
            hv=hv,
            show_unsaved_creds=False,
            include_local=True,
        )
        assert result.task_type == "TASK"


class TestTaskClassificationLocalAccountsLdapCache:
    TIER0_CACHE = {
        "admin": (True, ["Domain Admins"]),
        "administrator": (True, ["Domain Admins"]),
    }

    def test_local_accounts_not_tier0(self):
        for account in LOCAL_ACCOUNTS:
            row = _task_row(account)
            result = classify_task(
                row=row,
                meta={},
                runas=account,
                rel_path="Tasks\\Test",
                hv=None,
                show_unsaved_creds=False,
                include_local=True,
                tier0_cache=self.TIER0_CACHE,
            )
            assert result.task_type == "TASK", account

    def test_domain_qualified_administrator_still_tier0(self):
        result = classify_task(
            row=_task_row("CORP\\Administrator"),
            meta={},
            runas="CORP\\Administrator",
            rel_path="Tasks\\Test",
            hv=None,
            show_unsaved_creds=False,
            include_local=False,
            tier0_cache=self.TIER0_CACHE,
        )
        assert result.task_type == "TIER-0"


class TestServiceClassificationLocalAccounts:
    def test_local_accounts_not_tier0_or_priv(self, hv):
        for account in LOCAL_ACCOUNTS:
            row = _service_row(account)
            result = classify_service(row, account, hv=hv)
            assert result.task_type == "SERVICE", account
            assert row.type == "SERVICE", account

    def test_domain_qualified_administrator_still_tier0(self, hv):
        row = _service_row("CORP\\Administrator")
        result = classify_service(row, "CORP\\Administrator", hv=hv)
        assert result.task_type == "TIER-0"
        assert row.type == "TIER-0"

    def test_domain_qualified_priv_still_priv(self, hv):
        row = _service_row("CORP\\svc_sql")
        result = classify_service(row, "CORP\\svc_sql", hv=hv)
        assert result.task_type == "PRIV"


class TestServiceClassificationLocalAccountsLdapCache:
    TIER0_CACHE = {
        "admin": (True, ["Domain Admins"]),
        "administrator": (True, ["Domain Admins"]),
    }

    def test_local_accounts_not_tier0(self):
        for account in LOCAL_ACCOUNTS:
            row = _service_row(account)
            result = classify_service(row, account, hv=None, tier0_cache=self.TIER0_CACHE)
            assert result.task_type == "SERVICE", account

    def test_domain_qualified_administrator_still_tier0(self):
        row = _service_row("CORP\\Administrator")
        result = classify_service(row, "CORP\\Administrator", hv=None, tier0_cache=self.TIER0_CACHE)
        assert result.task_type == "TIER-0"
