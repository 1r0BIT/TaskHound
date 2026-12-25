"""
Test CLI argument parsing and validation.
"""

import sys
from unittest.mock import MagicMock, patch

import pytest


def test_help_output_includes_flags(monkeypatch, capsys):
    """--help documents loot/DPAPI, BloodHound, and LDAP flags."""
    from taskhound import cli

    monkeypatch.setattr(sys, "argv", ["taskhound", "--help"])
    with pytest.raises(SystemExit) as exc_info:
        cli.main()

    assert exc_info.value.code == 0
    output = capsys.readouterr().out
    for flag in (
        "--loot", "--dpapi-key",
        "--bh-live", "--bh-user", "--bh-connector",
        "--ldap-creds", "--ldap-hashes",
    ):
        assert flag in output, f"Missing {flag} flag"
    assert "DPAPI" in output, "Missing DPAPI section"
    assert "BloodHound" in output, "Missing BloodHound section"


def test_dpapi_key_validation_with_targets_file(tmp_path, capsys):
    """--dpapi-key with --targets-file must fail validation in online mode."""
    from taskhound.config import build_parser, validate_args

    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("10.0.0.10\n", encoding="utf-8")

    parser = build_parser()
    valid_args_list = [
        "--targets-file", str(targets_file),
        "-u", "user", "-p", "pass", "-d", "domain.local",
    ]

    # The same online invocation without --dpapi-key must validate cleanly.
    valid_args = parser.parse_args(valid_args_list)
    validate_args(valid_args)
    capsys.readouterr()

    args = parser.parse_args(valid_args_list + ["--dpapi-key", "0x123"])
    with pytest.raises(SystemExit) as exc_info:
        validate_args(args)

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    assert "--dpapi-key cannot be used with --targets-file" in captured.out


def test_bloodhound_live_requires_user(capsys):
    """Test that --bh-live requires SMB credentials for target scanning."""
    from taskhound import cli

    old_argv = sys.argv
    try:
        sys.argv = ["taskhound", "--bh-live"]

        with pytest.raises(SystemExit) as exc_info:
            cli.main()

        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        # When using --bh-live, we need auth
        assert "BloodHound authentication requires either" in captured.out

    finally:
        sys.argv = old_argv


def test_ldap_domain_sid_placeholder_does_not_mark_hv_loaded():
    """Domain-SID-only HV placeholder must not block LDAP tier0/pwd fallbacks."""
    from taskhound import cli
    from taskhound.utils.logging import set_verbosity

    captured = {}

    def fake_process_target(target, all_rows, **kwargs):
        captured["hv"] = kwargs.get("hv")
        return [], None

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "-u", "Administrator", "-p", "password", "-d", "ludus.domain",
            "-t", "10.0.0.10", "--dc", "10.0.0.11",
            "--loot", "off", "--opengraph", "off", "--threads", "1",
            "--disable", "confirm,rpc,validate-creds",
        ]

        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch(
                 "taskhound.resolver.fetch_known_domain_sids_via_ldap",
                 return_value={"S-1-5-21-1": MagicMock(is_intra_forest=True)},
             ), \
             patch("taskhound.resolver.set_netbios_ldap_credentials"), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target", side_effect=fake_process_target), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv
        set_verbosity(False, False)

    hv = captured.get("hv")
    assert hv is not None
    assert hv.hv_domain_sids
    assert hv.loaded is False


def test_offline_mode_no_nameError_on_service_rows(tmp_path):
    """Offline mode must reach exports with service_rows populated."""
    from taskhound import cli

    offline_dir = tmp_path / "offline_tasks"
    offline_dir.mkdir()

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "--offline", str(offline_dir),
            "--opsec",
            "--disable", "ldap,confirm",
        ]

        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch.object(cli, "process_offline_directory", return_value=[]), \
             patch.object(cli, "_handle_exports", return_value=None) as mock_exports, \
             patch.object(cli, "_handle_opengraph"), \
             patch("taskhound.cli.HighValueLoader", return_value=MagicMock(loaded=False)):

            cli.main()

            mock_exports.assert_called_once()
            call = mock_exports.call_args
            assert call.kwargs.get("service_rows") == [], (
                "_handle_exports should receive service_rows keyword"
            )
    finally:
        sys.argv = old_argv


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-01-15T10:00:00</Date>
    <Author>DOMAIN\\admin</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>DOMAIN\\admin</UserId>
      <LogonType>Password</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Windows\\System32\\cmd.exe</Command>
      <Arguments>/c echo test</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def test_offline_disk_passes_no_backup_flag_and_cleans_temp_dir(tmp_path):
    """--offline-disk with --disable backup must pass no_backup=True and clean temp dir."""
    from taskhound import cli

    mount = tmp_path / "mount"
    mount.mkdir()
    temp_backup = tmp_path / "taskhound_DISKHOST_tmp"
    temp_backup.mkdir()

    captured = {}
    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "--offline-disk", str(mount),
            "--opsec",
            "--disable", "backup,ldap",
        ]

        def fake_process(offline_dir, *args, **kwargs):
            captured["temp_exists_during_processing"] = temp_backup.exists()
            return []

        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch.object(cli, "process_offline_directory", side_effect=fake_process) as mock_offline, \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"), \
             patch("taskhound.engine.disk_loader.load_from_disk", return_value=("DISKHOST", str(temp_backup))) as mock_load:
            cli.main()
    finally:
        sys.argv = old_argv

    assert mock_load.call_args.kwargs["no_backup"] is True
    assert mock_load.call_args.kwargs["hostname"] is None
    assert mock_offline.call_args.kwargs["hostname"] == "DISKHOST"
    assert captured["temp_exists_during_processing"] is True
    assert not temp_backup.exists(), "ephemeral backup temp dir must be removed after offline processing"


def test_offline_disk_backup_enabled_keeps_backup_dir(tmp_path):
    """Without --disable backup, no_backup must be False and the backup dir must remain."""
    from taskhound import cli

    mount = tmp_path / "mount"
    mount.mkdir()
    backup_dir = tmp_path / "raw_backups" / "DISKHOST"
    backup_dir.mkdir(parents=True)

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "--offline-disk", str(mount),
            "--opsec",
            "--disable", "ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch.object(cli, "process_offline_directory", return_value=[]) as mock_offline, \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"), \
             patch("taskhound.engine.disk_loader.load_from_disk", return_value=("DISKHOST", str(backup_dir))) as mock_load:
            cli.main()
    finally:
        sys.argv = old_argv

    assert mock_load.call_args.kwargs["no_backup"] is False
    assert mock_offline.call_args.kwargs["hostname"] == "DISKHOST"
    assert backup_dir.exists()


def test_offline_disk_ephemeral_uses_detected_hostname_and_removes_temp(tmp_path):
    """End-to-end --offline-disk --disable backup: detected hostname and temp cleanup."""
    from taskhound import cli
    from taskhound.engine import disk_loader

    mount = tmp_path / "DISKIMG"
    tasks_dir = mount / "Windows" / "System32" / "Tasks"
    tasks_dir.mkdir(parents=True)
    (tasks_dir / "Task1").write_bytes(b"\xff\xfe" + TASK_XML.encode("utf-16-le"))

    ephemeral_dir = tmp_path / "taskhound_DISKIMG_ephemeral"
    ephemeral_dir.mkdir()

    captured_rows = []

    def fake_exports(args, all_rows, *a, **kwargs):
        captured_rows.extend(all_rows)
        return None

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "--offline-disk", str(mount),
            "--opsec",
            "--disable", "backup,ldap,confirm",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch.object(cli, "_handle_exports", side_effect=fake_exports), \
             patch.object(cli, "_handle_opengraph"), \
             patch.object(disk_loader.tempfile, "mkdtemp", return_value=str(ephemeral_dir)):
            cli.main()
    finally:
        sys.argv = old_argv

    assert len(captured_rows) == 1
    assert captured_rows[0].host == "DISKIMG"
    assert not ephemeral_dir.exists()


def test_offline_disk_dpapi_auto_extract_hides_key(tmp_path, capsys):
    """Auto-extracted DPAPI key must not be printed (not even a prefix)."""
    from taskhound import cli

    mount = tmp_path / "mount"
    mount.mkdir()
    temp_backup = tmp_path / "taskhound_DISKHOST_tmp"
    temp_backup.mkdir()
    secret_key = "0x" + "ab" * 20

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "--offline-disk", str(mount),
            "--opsec",
            "--disable", "backup,ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch.object(cli, "process_offline_directory", return_value=[]) as mock_offline, \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"), \
             patch("taskhound.engine.disk_loader.load_from_disk", return_value=("DISKHOST", str(temp_backup))) as mock_load, \
             patch("taskhound.engine.disk_loader.find_windows_root", return_value=tmp_path / "Windows") as mock_find, \
             patch(
                 "taskhound.engine.disk_loader.extract_dpapi_key_from_registry",
                 return_value=secret_key,
             ):
            cli.main()
    finally:
        sys.argv = old_argv

    output = capsys.readouterr().out
    assert "Auto-extracted DPAPI key" in output
    assert secret_key[:20] not in output
    assert secret_key not in output
    assert mock_offline.call_args.kwargs["dpapi_key"] == secret_key
    assert mock_find.call_count == 1, "Windows root must be detected once"
    assert mock_load.call_args.kwargs["windows_root"] == tmp_path / "Windows"


def test_preflight_targets_file_supplies_quick_target(tmp_path):
    """-T targets file without --dc must supply preflight's fallback target."""
    from taskhound import cli

    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("\n   \n10.0.0.42\n10.0.0.43\n", encoding="utf-8")

    processed = []

    def fake_process_target(target, all_rows, **kwargs):
        processed.append(target)
        return [], None

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "-u", "user", "-p", "pass", "-d", "corp.local",
            "-T", str(targets_file), "--threads", "1",
            "--loot", "off", "--opengraph", "off",
            "--disable", "confirm,rpc,validate-creds,ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check") as mock_preflight, \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target", side_effect=fake_process_target), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv

    assert mock_preflight.called
    assert mock_preflight.call_args.kwargs["targets"] == ["10.0.0.42"]
    assert processed == ["10.0.0.42", "10.0.0.43"]


@pytest.mark.parametrize(
    ("target_line", "expected_quick_target"),
    [
        ("10.0.0.0/30", "10.0.0.1"),
        ("host1", "host1.corp.local"),
    ],
)
def test_preflight_targets_file_normalizes_quick_target(tmp_path, target_line, expected_quick_target):
    """-T first target must be normalized (CIDR expanded, short names FQDN-ified)."""
    from taskhound import cli

    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(f"\n  \n{target_line}\n", encoding="utf-8")

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "-u", "user", "-p", "pass", "-d", "corp.local",
            "-T", str(targets_file), "--threads", "1",
            "--loot", "off", "--opengraph", "off",
            "--disable", "confirm,rpc,validate-creds,ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check") as mock_preflight, \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target", return_value=([], None)), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv

    assert mock_preflight.called
    assert mock_preflight.call_args.kwargs["targets"] == [expected_quick_target]


def test_preflight_auto_targets_supplies_quick_target_and_is_cached():
    """--auto-targets without --dc must resolve a preflight target, reused by the scan."""
    from taskhound import cli

    discovered = ["host1.corp.local", "host2.corp.local"]

    def fake_process_target(target, all_rows, **kwargs):
        return [], None

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "-u", "user", "-p", "pass", "-d", "corp.local",
            "--auto-targets", "--threads", "1",
            "--loot", "off", "--opengraph", "off",
            "--disable", "confirm,rpc,validate-creds,ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check") as mock_preflight, \
             patch.object(cli, "_auto_discover_targets", return_value=discovered) as mock_auto, \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target", side_effect=fake_process_target), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv

    assert mock_preflight.called
    assert mock_preflight.call_args.kwargs["targets"] == ["host1.corp.local"]
    assert mock_auto.call_count == 1


def test_rate_limit_routes_sequential_scan_through_async_engine():
    """--threads 1 with --rate-limit must still use AsyncTaskHound for throttling."""
    from taskhound import cli

    instances = []

    class FakeAsyncTaskHound:
        def __init__(self, config):
            self.config = config
            instances.append(self)

        def run(self, targets, process_fn, **kwargs):
            return []

    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound",
            "-u", "user", "-p", "pass", "-d", "corp.local",
            "-t", "10.0.0.10", "--threads", "1", "--rate-limit", "5",
            "--loot", "off", "--opengraph", "off",
            "--disable", "confirm,rpc,validate-creds,ldap,preflight",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target") as mock_process, \
             patch.object(cli, "AsyncTaskHound", FakeAsyncTaskHound), \
             patch.object(cli, "aggregate_results", return_value=([], [], [], 0)), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv

    assert len(instances) == 1
    assert instances[0].config.workers == 1
    assert instances[0].config.rate_limit == 5
    assert mock_process.call_count == 0


# --- P1-9: validation ordering, formats, nameserver, plain services -----------


def test_validate_args_offline_and_offline_disk_mutually_exclusive(tmp_path, capsys):
    """--offline + --offline-disk must fail even when the offline dir exists."""
    from taskhound.config import build_parser, validate_args

    offline_dir = tmp_path / "offline"
    offline_dir.mkdir()
    mount = tmp_path / "mount"
    mount.mkdir()

    args = build_parser().parse_args(["--offline", str(offline_dir), "--offline-disk", str(mount)])
    with pytest.raises(SystemExit) as exc_info:
        validate_args(args)

    assert exc_info.value.code == 1
    assert "Cannot use both --offline and --offline-disk" in capsys.readouterr().out


def test_validate_args_offline_disk_missing_path_rejected(tmp_path, capsys):
    """--offline-disk nonexistent path must be validated (not silently accepted)."""
    from taskhound.config import build_parser, validate_args

    args = build_parser().parse_args(["--offline-disk", str(tmp_path / "missing")])
    with pytest.raises(SystemExit) as exc_info:
        validate_args(args)

    assert exc_info.value.code == 1
    assert "Offline disk mount point does not exist" in capsys.readouterr().out


def test_validate_args_offline_disk_file_path_rejected(tmp_path, capsys):
    """--offline-disk path must be a directory."""
    from taskhound.config import build_parser, validate_args

    not_a_dir = tmp_path / "image.vhdx"
    not_a_dir.write_text("x", encoding="utf-8")
    args = build_parser().parse_args(["--offline-disk", str(not_a_dir)])
    with pytest.raises(SystemExit) as exc_info:
        validate_args(args)

    assert exc_info.value.code == 1
    assert "Offline disk path must be a directory" in capsys.readouterr().out


def test_aes_key_implies_kerberos(monkeypatch):
    """--aes-key alone must set args.kerberos (before Kerberos/IP validation)."""
    from taskhound.config import build_parser, validate_args

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    args = build_parser().parse_args([
        "-u", "user", "-d", "corp.local", "-t", "host1.corp.local",
        "--aes-key", "a" * 32,
        "--disable", "confirm,rpc,validate-creds,ldap",
    ])
    validate_args(args)

    assert args.kerberos is True
    assert args.aes_key == "a" * 32


def test_aes_key_alone_triggers_kerberos_ip_rejection(monkeypatch, capsys):
    """--aes-key alone must hit the Kerberos + IP target check."""
    from taskhound.config import build_parser, validate_args

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    args = build_parser().parse_args([
        "-u", "user", "-d", "corp.local", "-t", "10.0.0.10",
        "--aes-key", "a" * 32,
    ])
    with pytest.raises(SystemExit) as exc_info:
        validate_args(args)

    assert exc_info.value.code == 1
    assert "Targets verification failed" in capsys.readouterr().out


def test_enumerate_from_ldap_forwards_nameserver_and_aes_key(monkeypatch):
    """--auto-targets LDAP enumeration must pass --nameserver (and aes_key) through."""
    from types import SimpleNamespace

    from taskhound import cli

    captured = {}

    def fake_enumerate(**kwargs):
        captured.update(kwargs)
        return ["host1.corp.local"]

    monkeypatch.setattr("taskhound.utils.ldap.enumerate_domain_computers_filtered", fake_enumerate)
    args = SimpleNamespace(
        dc_ip="10.0.0.1", domain="corp.local", username="u", password=None, hashes=None,
        ldap_domain=None, ldap_user=None, ldap_password=None, ldap_hashes=None,
        kerberos=False, aes_key="ab" * 16, nameserver="10.0.0.53", dns_tcp=True,
    )

    computers, source = cli._enumerate_from_ldap(args, False, False, 60, None)

    assert computers == ["host1.corp.local"]
    assert source == "LDAP"
    assert captured["nameserver"] == "10.0.0.53"
    assert captured["aes_key"] == "ab" * 16
    assert captured["kerberos"] is True


def test_handle_exports_plain_forwards_service_rows(tmp_path, monkeypatch):
    """Plain output must receive service_rows (services-only scan still renders)."""
    from types import SimpleNamespace

    from taskhound import cli

    captured = {}

    def fake_plain(outdir, rows, **kwargs):
        captured.update(outdir=outdir, rows=rows, kwargs=kwargs)

    monkeypatch.setattr(cli, "write_rich_plain", fake_plain)
    monkeypatch.setattr(cli, "print_decrypted_credentials", lambda *a, **kw: None)

    args = SimpleNamespace(
        output_dir=str(tmp_path), output_formats={"plain"}, bh_opengraph=False,
        no_summary=True, backup=False, services_only=False, domain="corp.local",
    )
    service_rows = [{"host": "host1.corp.local", "type": "SERVICE"}]

    cli._handle_exports(args, [], True, None, 0, [], service_rows=service_rows)

    assert captured["outdir"] == str(tmp_path / "plain")
    assert captured["rows"] == []
    assert captured["kwargs"]["service_rows"] == service_rows


@pytest.mark.parametrize(
    ("og_args", "expected"),
    [
        (["--opengraph", "off"], False),
        (["--opengraph", "generate", "--bh-user", "bh", "--bh-password", "bp"], True),
    ],
)
def test_process_kwargs_collect_local_users_gated_on_opengraph(monkeypatch, og_args, expected):
    """SAMR local-user enumeration runs only when OpenGraph generation is enabled."""
    from taskhound import cli
    from taskhound.utils.logging import set_verbosity

    captured = {}

    def fake_process_target(target, all_rows, **kwargs):
        captured.update(kwargs)
        return [], None

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound", "-u", "user", "-p", "pass", "-d", "corp.local",
            "-t", "10.0.0.10", "--threads", "1", "--loot", "off",
            *og_args,
            "--disable", "confirm,rpc,validate-creds,ldap",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check"), \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.connectors.connect_bloodhound", return_value=(None, None)), \
             patch("taskhound.resolver.prefetch_computer_sids"), \
             patch.object(cli, "process_target", side_effect=fake_process_target), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv
        set_verbosity(False, False)

    assert captured["collect_local_users"] is expected


def test_aes_key_threaded_to_resolution_laps_and_preflight(monkeypatch):
    """--aes-key must reach resolver/LAPS helpers and preflight/AuthContext."""
    from taskhound import cli
    from taskhound.utils.logging import set_verbosity

    aes_key = "ab" * 16
    captured = {}

    def fake_process_target(target, all_rows, **kwargs):
        captured["auth"] = kwargs["auth"]
        return [], None

    fake_laps = MagicMock()
    fake_laps.get_statistics.return_value = {"usable": 0, "mslaps": 0, "legacy": 0, "encrypted": 0}

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    old_argv = sys.argv
    try:
        sys.argv = [
            "taskhound", "-u", "user", "-d", "corp.local",
            "-t", "host1.corp.local", "--aes-key", aes_key,
            "--laps", "--threads", "1", "--loot", "off", "--opengraph", "off",
            "--disable", "confirm,rpc,validate-creds",
        ]
        with patch.object(cli, "print_banner"), \
             patch.object(cli, "preflight_credential_check") as mock_preflight, \
             patch.object(cli, "init_cache", return_value=MagicMock()), \
             patch("taskhound.resolver.fetch_known_domain_sids_via_ldap", return_value={}) as mock_fetch, \
             patch("taskhound.resolver.set_netbios_ldap_credentials") as mock_netbios, \
             patch("taskhound.resolver.prefetch_computer_sids") as mock_prefetch, \
             patch.object(cli, "get_laps_passwords", return_value=fake_laps) as mock_laps, \
             patch.object(cli, "process_target", side_effect=fake_process_target), \
             patch.object(cli, "_handle_exports", return_value=None), \
             patch.object(cli, "_handle_opengraph"):
            cli.main()
    finally:
        sys.argv = old_argv
        set_verbosity(False, False)

    assert mock_preflight.call_args.kwargs["aes_key"] == aes_key
    assert mock_preflight.call_args.kwargs["kerberos"] is True
    assert mock_fetch.call_args.kwargs["aes_key"] == aes_key
    assert mock_fetch.call_args.kwargs["kerberos"] is True
    assert mock_netbios.call_args.kwargs["aes_key"] == aes_key
    assert mock_prefetch.call_args.kwargs["aes_key"] == aes_key
    assert mock_laps.call_args.kwargs["aes_key"] == aes_key
    assert captured["auth"].kerberos is True
    assert captured["auth"].aes_key == aes_key


@pytest.mark.parametrize(
    "argv",
    [
        ["--help"],
        ["--offline-disk", "/nonexistent_taskhound_mount"],
    ],
)
def test_startup_avoids_heavy_imports(argv):
    """--help and validation errors must not import engine/laps/impacket."""
    import subprocess

    script = (
        "import sys\n"
        "sys.argv = ['taskhound', *sys.argv[1:]]\n"
        "from taskhound import cli\n"
        "try:\n"
        "    cli.main()\n"
        "except SystemExit:\n"
        "    pass\n"
        "heavy = [m for m in ('taskhound.engine', 'taskhound.laps', 'impacket')\n"
        "         if any(k == m or k.startswith(m + '.') for k in sys.modules)]\n"
        "print('HEAVY:' + ','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, *argv],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == "HEAVY:"


# --- P1-8 CLI wiring: OpenGraph config, timeout, API-key auto-targets --------


def _make_og_args(tmp_path, **overrides):
    from types import SimpleNamespace

    base = {
        "domain": "corp.local", "ldap_domain": None, "ldap_user": None, "ldap_password": None,
        "username": "user", "password": None, "hashes": None, "dc_ip": "10.0.0.1",
        "kerberos": False, "aes_key": None, "output_dir": str(tmp_path),
        "bh_allow_orphans": False, "bh_opengraph": True, "bh_no_upload": True,
        "bh_connector": "http://bh:8080", "bh_user": None, "bh_password": None,
        "bh_api_key": None, "bh_api_key_id": None, "bh_timeout": None,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


@pytest.mark.parametrize(
    ("overrides", "expected_aes"),
    [
        ({"kerberos": True}, None),
        ({"aes_key": "ab" * 16}, "ab" * 16),
    ],
)
def test_handle_opengraph_ldap_config_for_ccache_and_aes_key(tmp_path, monkeypatch, overrides, expected_aes):
    """ccache Kerberos / AES-key runs must still get an OpenGraph LDAP fallback config."""
    from taskhound import cli

    captured = {}

    def fake_generate(**kwargs):
        captured.update(kwargs)
        return None

    monkeypatch.setattr(cli, "generate_opengraph_files", fake_generate)
    monkeypatch.setattr(cli, "_upload_opengraph_batch", lambda *a, **kw: None)

    args = _make_og_args(tmp_path, **overrides)
    cli._handle_opengraph(args, [], None)

    ldap_config = captured["ldap_config"]
    assert ldap_config is not None
    assert ldap_config["kerberos"] is True
    assert ldap_config["aes_key"] == expected_aes


@pytest.mark.parametrize(
    ("connector", "expected_url"),
    [
        ("https://bh.example.com:9443", "https://bh.example.com:9443"),
        ("https://bh.example.com", "https://bh.example.com:443"),
    ],
)
def test_handle_opengraph_preserves_scheme_port_and_forwards_timeout(
    tmp_path, monkeypatch, connector, expected_url
):
    """OpenGraph connector must keep scheme/port and receive BloodHoundConfig.bh_timeout."""
    from taskhound import cli

    created = {}

    class FakeConnector:
        def __init__(self, **kwargs):
            created.update(kwargs)

    monkeypatch.setattr(cli, "generate_opengraph_files", lambda **kw: None)
    monkeypatch.setattr(cli, "_upload_opengraph_batch", lambda *a, **kw: None)
    monkeypatch.setattr("taskhound.connectors.bloodhound.BloodHoundConnector", FakeConnector)

    args = _make_og_args(
        tmp_path, bh_connector=connector, bh_user="u", bh_password="p", bh_timeout=77,
    )
    cli._handle_opengraph(args, [], None)

    assert created["ip"] == expected_url
    assert created["timeout"] == 77


def test_upload_opengraph_batch_forwards_bh_timeout(tmp_path, monkeypatch):
    """_upload_opengraph_batch must forward bh_timeout to upload_opengraph_batch."""
    import json

    from taskhound import cli
    from taskhound.config_model import BloodHoundConfig

    og_file = tmp_path / "og.json"
    og_file.write_text(json.dumps({"nodes": [{"id": "x"}], "edges": []}), encoding="utf-8")
    captured = {}

    def fake_upload(**kwargs):
        captured.update(kwargs)
        return [True]

    monkeypatch.setattr("taskhound.output.bloodhound.upload_opengraph_batch", fake_upload)
    monkeypatch.setattr(cli, "print_opengraph_section", lambda **kw: None)

    bh_config = BloodHoundConfig(
        bh_connector="http://bh:8080", bh_username="u", bh_password="p", bh_timeout=77,
    )
    cli._upload_opengraph_batch(bh_config, [str(og_file)])

    assert captured["timeout"] == 77


def test_enumerate_from_bloodhound_api_key_only_uses_signed_request(monkeypatch):
    """--auto-targets with API-key-only BloodHound creds must use HMAC signing + timeout."""
    from taskhound import cli
    from taskhound.config_model import BloodHoundConfig

    signed = {}
    resp = MagicMock(status_code=200)
    resp.json.return_value = {
        "data": {
            "nodes": {
                "n1": {
                    "properties": {
                        "name": "HOST1.CORP.LOCAL",
                        "enabled": True,
                        "distinguishedname": "CN=HOST1,OU=Servers,DC=corp,DC=local",
                    }
                }
            }
        }
    }

    def fake_signed(method, uri, base_url, api_key, api_key_id, body=None, timeout=30):
        signed.update(
            method=method, uri=uri, base_url=base_url,
            api_key=api_key, api_key_id=api_key_id, timeout=timeout,
        )
        return resp

    def fail_token(*a, **kw):
        raise AssertionError("username/password token path must not run for API-key creds")

    monkeypatch.setattr("taskhound.utils.bh_auth.bhce_signed_request", fake_signed)
    monkeypatch.setattr("taskhound.utils.bh_api.get_bloodhound_token", fail_token)
    monkeypatch.setattr("taskhound.utils.bh_api.enumerate_computers_from_bloodhound", fail_token)

    bh_config = BloodHoundConfig(
        bh_connector="https://bh.example.com:9443",
        bh_api_key="secret", bh_api_key_id="kid", bh_timeout=77,
    )
    computers, source = cli._enumerate_from_bloodhound(
        bh_config, include_dcs=False, include_disabled=False, stale_threshold=0,
        filter_preset=None, ldap_filter_raw=None,
    )

    assert computers == ["HOST1.CORP.LOCAL"]
    assert source == "BloodHound"
    assert signed["method"] == "POST"
    assert signed["uri"] == "/api/v2/graphs/cypher"
    assert signed["base_url"] == "https://bh.example.com:9443"
    assert signed["api_key"] == "secret"
    assert signed["api_key_id"] == "kid"
    assert signed["timeout"] == 77


def test_enumerate_from_bloodhound_password_path_forwards_timeout(monkeypatch):
    """Username/password auto-targets must forward bh_timeout to token + enumerate calls."""
    from taskhound import cli
    from taskhound.config_model import BloodHoundConfig

    calls = {}

    def fake_token(**kwargs):
        calls["token"] = kwargs
        return "tok"

    def fake_enum(**kwargs):
        calls["enum"] = kwargs
        return []

    monkeypatch.setattr("taskhound.utils.bh_api.get_bloodhound_token", fake_token)
    monkeypatch.setattr("taskhound.utils.bh_api.enumerate_computers_from_bloodhound", fake_enum)

    bh_config = BloodHoundConfig(
        bh_connector="http://bh:8080", bh_username="u", bh_password="p", bh_timeout=77,
    )
    computers, source = cli._enumerate_from_bloodhound(
        bh_config, include_dcs=False, include_disabled=False, stale_threshold=0,
        filter_preset=None, ldap_filter_raw=None,
    )

    assert (computers, source) == ([], None)
    assert calls["token"]["timeout"] == 77
    assert calls["enum"]["timeout"] == 77
