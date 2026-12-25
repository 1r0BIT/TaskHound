"""Regression tests for OnceOnly flags interacting with TOML config defaults (P0-8)."""

import pytest

from taskhound.config import build_parser


@pytest.fixture
def config_cwd(tmp_path, monkeypatch):
    """Run in a temp cwd containing a taskhound.toml with auth and target defaults."""
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "taskhound.toml").write_text(
        """
[authentication]
username = "cfg_user"
password = "cfg_pass"
domain = "cfg.domain"

[target]
target = "10.0.0.1"
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize(
    ("argv", "attr", "expected"),
    [
        (["-u", "cli_user"], "username", "cli_user"),
        (["-p", "cli_pass"], "password", "cli_pass"),
        (["-d", "cli.domain"], "domain", "cli.domain"),
        (["-t", "10.0.0.2"], "target", "10.0.0.2"),
        (["--username", "long_user"], "username", "long_user"),
        (["--password", "long_pass"], "password", "long_pass"),
        (["--domain", "long.domain"], "domain", "long.domain"),
        (["--target", "10.0.0.3"], "target", "10.0.0.3"),
    ],
)
def test_cli_overrides_toml_default(config_cwd, argv, attr, expected):
    args = build_parser().parse_args(["--offline", "/path", *argv])
    assert getattr(args, attr) == expected


def test_toml_defaults_preserved_when_cli_omits(config_cwd):
    args = build_parser().parse_args(["--offline", "/path"])
    assert args.username == "cfg_user"
    assert args.password == "cfg_pass"
    assert args.domain == "cfg.domain"
    assert args.target == "10.0.0.1"


@pytest.mark.parametrize(
    "flag",
    ["-u", "-p", "-d", "-t"],
)
def test_duplicate_cli_flag_still_rejected_with_toml_defaults(config_cwd, capsys, flag):
    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args(["--offline", "/path", flag, "a", flag, "b"])
    assert exc_info.value.code == 2
    assert "can only be specified once" in capsys.readouterr().err


def test_duplicate_cli_flag_rejected_without_toml_defaults(capsys):
    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args(["-u", "a", "-u", "b"])
    assert exc_info.value.code == 2
    assert "can only be specified once" in capsys.readouterr().err


def test_repeated_parse_calls_do_not_leak_onceonly_state(config_cwd):
    parser = build_parser()
    first = parser.parse_args(["--offline", "/path", "-u", "first"])
    assert first.username == "first"
    second = parser.parse_args(["--offline", "/path", "-u", "second"])
    assert second.username == "second"
    third = parser.parse_args(["--offline", "/path"])
    assert third.username == "cfg_user"
