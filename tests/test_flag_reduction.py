"""Tests for the v2.0.0 flag-reduction derivations in config.validate_args.

Covers the collapsed flags (--loot, --opengraph, --ldap-creds) and the
--disable/--enable subsystem model + --opsec preset, including the config-file
precedence fix (a config-disabled subsystem can be re-enabled from the CLI).
"""

from unittest.mock import patch

import pytest

from taskhound.config import _parse_subsystems, build_parser, validate_args


def _args(argv):
    """Parse argv (offline mode to skip auth requirements) and run validate_args."""
    args = build_parser().parse_args(["--offline", "/path", *argv])
    with patch("taskhound.config.os.path.isdir", return_value=True), \
         patch("taskhound.config.os.path.exists", return_value=True):
        validate_args(args)
    return args


# --- --loot {off,files,full} ---------------------------------------------------

def test_loot_default_full():
    a = _args([])
    assert a.loot is True and a.no_lsa is False


def test_loot_files_skips_lsa():
    a = _args(["--loot", "files"])
    assert a.loot is True and a.no_lsa is True


def test_loot_off():
    a = _args(["--loot", "off"])
    assert a.loot is False


def test_opsec_forces_loot_off():
    a = _args(["--loot", "full", "--opsec"])
    assert a.loot is False  # preset wins regardless of the dial


# --- --opengraph {off,generate,upload} ----------------------------------------

def test_opengraph_unset_leaves_autoenable():
    a = _args([])
    assert a.bh_opengraph is False and a.bh_no_upload is False


# generate/upload enable OpenGraph, which auto-enables bh_live and thus needs creds
_BH_CREDS = ["--bh-user", "u", "--bh-password", "p"]


def test_opengraph_generate():
    a = _args(["--opengraph", "generate", *_BH_CREDS])
    assert a.bh_opengraph is True and a.bh_no_upload is True


def test_opengraph_upload():
    a = _args(["--opengraph", "upload", *_BH_CREDS])
    assert a.bh_opengraph is True and a.bh_no_upload is False


def test_opengraph_off_survives_credentials():
    # Even with BHCE creds present, explicit off must stay off (the new capability).
    a = build_parser().parse_args([
        "--offline", "/path", "--opengraph", "off",
        "--bh-user", "u", "--bh-password", "p", "--bh-connector", "http://bh:8080",
    ])
    with patch("taskhound.config.os.path.isdir", return_value=True), \
         patch("taskhound.config.os.path.exists", return_value=True):
        validate_args(a)
    assert a.bh_opengraph is False


# --- --ldap-creds parsing ------------------------------------------------------

@pytest.mark.parametrize("token,dom,user,pw", [
    ("corp.local/svc:P@ss:w0rd", "corp.local", "svc", "P@ss:w0rd"),  # password keeps colons
    ("corp.local/svc", "corp.local", "svc", None),
    ("corp.local/", "corp.local", None, None),                        # domain-only override
    ("svc:pw", None, "svc", "pw"),
    ("svc", None, "svc", None),
])
def test_ldap_creds_parse(token, dom, user, pw):
    a = _args(["--ldap-creds", token])
    assert a.ldap_domain == dom
    assert a.ldap_user == user
    assert a.ldap_password == pw


# --- --disable / --enable subsystem model -------------------------------------

def test_disable_multiple():
    a = _args(["--disable", "ldap,rpc"])
    assert a.no_ldap is True and a.no_rpc is True


def test_disable_rpc_implies_credguard_and_validate_off():
    a = _args(["--disable", "rpc"])
    assert a.no_rpc is True
    assert a.credguard_detect is False
    assert a.validate_creds is False
    assert a.loot is True  # rpc disable must not touch looting


def test_enable_overrides_opsec():
    a = _args(["--opsec", "--enable", "ldap"])
    assert a.no_ldap is False  # --enable wins over the preset
    assert a.no_rpc is True    # other preset subsystems still disabled


def test_opsec_preset_equivalence():
    a = _args(["--opsec"])
    assert a.no_ldap is True
    assert a.no_rpc is True
    assert a.credguard_detect is False
    assert a.validate_creds is False
    assert a.loot is False
    assert a.threads == 1


def test_config_disable_credguard_takes_effect_and_cli_enable_overrides():
    parser = build_parser()
    with patch("taskhound.config.os.path.isdir", return_value=True), \
         patch("taskhound.config.os.path.exists", return_value=True):
        a = parser.parse_args(["--offline", "/path"])
        a.config_disable = ["credguard"]
        validate_args(a)
        assert a.credguard_detect is False

        a = parser.parse_args(["--offline", "/path", "--enable", "credguard"])
        a.config_disable = ["credguard"]
        validate_args(a)
        assert a.credguard_detect is True


def test_config_disable_takes_effect_and_cli_enable_overrides():
    # The old bug: a config-file disable was clobbered / could not be re-enabled from CLI.
    parser = build_parser()

    with patch("taskhound.config.os.path.isdir", return_value=True), \
         patch("taskhound.config.os.path.exists", return_value=True):
        # config disables validate-creds -> it must actually take effect
        a = parser.parse_args(["--offline", "/path"])
        a.config_disable = ["validate-creds"]
        validate_args(a)
        assert a.validate_creds is False

        # ...and --enable validate-creds from the CLI must override the config-file disable
        a = parser.parse_args(["--offline", "/path", "--enable", "validate-creds"])
        a.config_disable = ["validate-creds"]
        validate_args(a)
        assert a.validate_creds is True


def test_unknown_subsystem_token_exits():
    with pytest.raises(SystemExit):
        _parse_subsystems("ldpa", "--disable")  # typo -> hard error (did-you-mean)


def test_parse_subsystems_accepts_list_and_string():
    assert _parse_subsystems("ldap,rpc", "--disable") == ["ldap", "rpc"]
    assert _parse_subsystems(["ldap", "rpc"], "config") == ["ldap", "rpc"]


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-q"]))
