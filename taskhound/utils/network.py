import importlib
import sys
from typing import TYPE_CHECKING, Any

from .dns import discover_domain_controllers
from .helpers import domain_to_base_dn, is_ipv4, parse_ntlm_hashes
from .logging import good, info, warn

if TYPE_CHECKING:
    from ..resolver import extract_domain_sid_from_hv
    from ..resolver.backends import resolve_sid_via_ldap

# Resolver imports pull impacket/cryptography; defer them until LDAP tests run.
_LAZY_IMPORTS = {
    "extract_domain_sid_from_hv": ("..resolver", "extract_domain_sid_from_hv"),
    "resolve_sid_via_ldap": ("..resolver.backends", "resolve_sid_via_ldap"),
}


def _resolve_lazy(name: str) -> Any:
    module_name, attr = _LAZY_IMPORTS[name]
    return getattr(importlib.import_module(module_name, __package__), attr)


def __getattr__(name: str) -> Any:
    if name not in _LAZY_IMPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = _resolve_lazy(name)
    globals()[name] = value
    return value


def _ensure_loaded(*names: str) -> None:
    """Load deferred symbols into module globals, preserving patched attributes."""
    for name in names:
        if name not in globals():
            globals()[name] = _resolve_lazy(name)


def preflight_credential_check(
    domain: str | None,
    username: str | None,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    dc_ip: str | None,
    timeout: int,
    aes_key: str | None = None,
    ldap_domain: str | None = None,
    ldap_user: str | None = None,
    ldap_password: str | None = None,
    ldap_hashes: str | None = None,
    no_ldap: bool = False,
    targets: list | None = None,
    nameserver: str | None = None,
    dns_tcp: bool = False,
):
    """Validate credentials before scanning to prevent account lockout.

    Tests main auth (SMB) and dedicated LDAP auth (if specified) with a
    single authentication attempt each.  If either fails, the tool aborts
    immediately so the operator can fix the issue before lockout policies
    are triggered across multiple targets.

    Skipped for local auth (domain='.') since there is no domain lockout risk.
    """
    if not domain or not username:
        return  # offline mode or missing args — validate_args handles this
    if domain == ".":
        return  # local auth — no domain lockout risk

    info("Pre-flight credential check...")
    smb_target: str | None = None

    # --- 1. Main auth: test SMB against the DC ---
    # For Kerberos the SMB service ticket is cifs/<remoteName>; an IP produces a
    # bogus SPN (KDC_ERR_S_PRINCIPAL_UNKNOWN), and a domain-credential check
    # belongs against the DC/KDC — never a scan target. So under Kerberos we
    # require a DC *hostname* (from --dc, else DNS-SRV discovery) and skip the
    # SMB check if only an IP is known. NTLM has no SPN constraint, so it may
    # fall back to the first scan target.
    if kerberos:
        if dc_ip and not is_ipv4(dc_ip):
            smb_target = dc_ip
        else:
            try:
                dcs = discover_domain_controllers(domain, nameserver=nameserver, use_tcp=dns_tcp)
            except Exception:
                dcs = []
            smb_target = next((d for d in dcs if not is_ipv4(d)), None)
        if not smb_target:
            warn(
                "Pre-flight: Kerberos credential check needs a DC hostname/FQDN "
                "(pass --dc <hostname>) — skipping SMB check"
            )
    else:
        smb_target = dc_ip
        if not smb_target and targets:
            smb_target = targets[0]
        if not smb_target:
            warn("Pre-flight: no --dc or target available for credential test — skipping")
            return

    if smb_target:
        try:
            from ..smb.connection import smb_connect

            smb = smb_connect(
                target=smb_target,
                domain=domain,
                username=username,
                password=password,
                hashes=hashes,
                kerberos=kerberos,
                dc_ip=dc_ip,
                timeout=timeout,
                aes_key=aes_key,
            )
            smb.close()
            good(f"Pre-flight: main credentials validated ({username}@{domain} → {smb_target})")
        except Exception as e:
            err_str = str(e)
            # Detect common auth failures
            is_auth_failure = any(tok in err_str.upper() for tok in [
                "STATUS_LOGON_FAILURE",
                "STATUS_ACCOUNT_DISABLED",
                "STATUS_ACCOUNT_LOCKED_OUT",
                "STATUS_PASSWORD_EXPIRED",
                "STATUS_PASSWORD_MUST_CHANGE",
                "KDC_ERR_PREAUTH_FAILED",
                "KDC_ERR_CLIENT_REVOKED",
                "KDC_ERR_C_PRINCIPAL_UNKNOWN",
            ])
            if is_auth_failure:
                from .console import console
                console.print(
                    f"\n[bold red]CREDENTIAL CHECK FAILED[/] — main auth ({username}@{domain}) "
                    f"against {smb_target}:\n  {err_str}\n\n"
                    "[bold yellow]Aborting to prevent account lockout.[/]\n"
                    "Fix credentials and retry. "
                    "If you are sure the creds are correct, check lockout threshold and DC reachability."
                )
                sys.exit(1)
            else:
                # Non-auth error (network timeout, connection refused, etc.)
                # Warn but don't abort — the target might just be unreachable
                warn(f"Pre-flight: could not verify main credentials against {smb_target}: {err_str}")
                warn("Proceeding anyway — this may be a connectivity issue, not a credential problem")

    # --- 2. Dedicated LDAP auth (if different from main) ---
    if no_ldap:
        return
    has_dedicated_ldap = ldap_user or ldap_domain or ldap_password or ldap_hashes
    if not has_dedicated_ldap:
        return  # LDAP uses same creds as main — already validated above

    from ..auth.context import effective_ldap_creds

    eff_ldap_domain, eff_ldap_user, eff_ldap_pass, eff_ldap_hashes = effective_ldap_creds(
        domain, username, password, hashes, ldap_domain, ldap_user, ldap_password, ldap_hashes
    )

    if not eff_ldap_pass and not eff_ldap_hashes:
        return  # nothing to test

    ldap_target = dc_ip
    if not ldap_target:
        warn("Pre-flight: no --dc for LDAP credential test — skipping")
        return
    if not eff_ldap_domain:
        return

    try:
        from impacket.ldap import ldap as ldap_mod

        base_dn = domain_to_base_dn(eff_ldap_domain)
        lmhash, nthash = parse_ntlm_hashes(eff_ldap_hashes)
        conn = ldap_mod.LDAPConnection(f"ldap://{ldap_target}", base_dn)
        conn.login(
            eff_ldap_user,
            eff_ldap_pass or "",
            eff_ldap_domain,
            lmhash=lmhash,
            nthash=nthash,
        )
        # Quick search to confirm we have read access
        conn.search(searchFilter="(objectClass=domain)", attributes=["distinguishedName"], sizeLimit=1)
        good(f"Pre-flight: LDAP credentials validated ({eff_ldap_user}@{eff_ldap_domain} → {ldap_target})")
    except Exception as e:
        err_str = str(e)
        is_auth_failure = any(tok in err_str.lower() for tok in [
            "invalidcredentials",
            "data 52e",   # AD error code for invalid credentials
            "data 532",   # password expired
            "data 533",   # account disabled
            "data 701",   # account expired
            "data 775",   # account locked
        ])
        if is_auth_failure:
            from .console import console
            console.print(
                f"\n[bold red]CREDENTIAL CHECK FAILED[/] — LDAP auth ({eff_ldap_user}@{eff_ldap_domain}) "
                f"against {ldap_target}:\n  {err_str}\n\n"
                "[bold yellow]Aborting to prevent account lockout.[/]\n"
                "Fix --ldap-user / --ldap-password and retry."
            )
            sys.exit(1)
        else:
            warn(f"Pre-flight: could not verify LDAP credentials against {ldap_target}: {err_str}")
            warn("Proceeding anyway — this may be a connectivity issue")


def verify_ldap_connection(
    domain: str | None,
    dc_ip: str | None,
    username: str | None,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    no_ldap: bool,
    ldap_domain: str | None = None,
    ldap_user: str | None = None,
    ldap_password: str | None = None,
    ldap_hashes: str | None = None,
    hv_loader=None,
    aes_key: str | None = None,
):
    """Test LDAP connection and SID resolution capability during initialization."""
    if no_ldap:
        info("LDAP resolution disabled - skipping connection test")
        return

    # Determine which credentials to use for LDAP test
    # Priority: dedicated LDAP credentials > main auth credentials
    from ..auth.context import effective_ldap_creds

    test_domain, test_username, test_password, test_hashes = effective_ldap_creds(
        domain, username, password, hashes, ldap_domain, ldap_user, ldap_password, ldap_hashes
    )

    # LDAP SID resolution supports passwords, NTLM hashes, and Kerberos AES keys.
    if not test_password and not test_hashes and not aes_key:
        warn("LDAP test skipped - no credentials available (password or hashes)")
        return

    if not test_domain or not test_username:
        warn(f"LDAP test skipped - missing credentials (domain={test_domain}, username={test_username})")
        return

    info("Testing LDAP connection and SID resolution...")

    # Show which credentials to use for the test
    if ldap_user or ldap_domain:
        info(f"Using dedicated LDAP credentials: {test_username}@{test_domain}")
    else:
        info(f"Using main auth credentials for LDAP: {test_username}@{test_domain}")

    # Test with the well-known Administrator SID (RID 500) which should exist in most domains
    # Build the domain SID by taking the first 3 parts and appending -500
    test_sid = None

    # For testing purposes, we'll try to resolve a well-known SID
    # We use the local Administrator account SID pattern: S-1-5-21-<domain>-500
    # Since we don't know the exact domain SID, we'll use a fallback approach
    try:
        # Try to get a realistic test SID from BloodHound data first
        _ensure_loaded("extract_domain_sid_from_hv", "resolve_sid_via_ldap")
        test_sid = extract_domain_sid_from_hv(hv_loader)

        if not test_sid:
            info("No BloodHound data available - skipping SID resolution test")
            info("LDAP connectivity test completed (SID resolution will be tested during actual execution)")
            return
        else:
            info("Using domain SID derived from BloodHound data for realistic testing")

        info(f"Testing SID resolution with: {test_sid}")
        result = resolve_sid_via_ldap(
            test_sid,
            test_domain,
            dc_ip,
            test_username,
            test_password,
            test_hashes,
            kerberos,
            aes_key=aes_key,
        )

        if result:
            good(f"LDAP test successful: {test_sid} -> {result}")
            good("SID resolution initialized and ready")
        else:
            # Check if the domain SID from BloodHound matches the target domain
            test_domain_sid = "-".join(test_sid.split("-")[:-1])  # Remove RID to get domain SID
            warn(f"LDAP test failed: Could not resolve {test_sid}")
            info("This may be normal if BloodHound data is from a different domain than the target")
            info(f"BloodHound domain SID: {test_domain_sid}")
            info("SID resolution will still work for actual SIDs from the target domain")

    except ImportError as e:
        warn(f"LDAP test failed: Missing dependencies - {e}")
    except Exception as e:
        warn(f"LDAP test failed: {e}")
