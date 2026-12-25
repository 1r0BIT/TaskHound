# Helper utilities for task processing.
#
# Contains shared helper functions used by both online and offline
# processing modules.

import os
import traceback
from collections.abc import Sequence
from typing import Any

from ..utils.helpers import netbios_from_fqdn
from ..utils.logging import good, info, warn


def setup_backup_directory(target: str, backup_dir: str | None) -> str | None:
    """
    Create backup directory structure for raw XML files.

    Directory structure:
        backup_dir/
        └── <target>/
            └── tasks/       <- XML files go here
                └── *.xml

    Args:
        target: Target host identifier
        backup_dir: Base backup directory path (e.g., ./output/raw_backups)

    Returns:
        Path to target-specific tasks backup directory, or None if disabled/failed
    """
    if not backup_dir:
        return None

    # Create tasks subdirectory for XML files
    backup_target_dir = os.path.join(backup_dir, target, "tasks")
    try:
        os.makedirs(backup_target_dir, exist_ok=True)
        good(f"{target}: Raw XML backup enabled - saving to {backup_target_dir}")
        return backup_target_dir
    except Exception as e:
        warn(f"{target}: Failed to create backup directory {backup_target_dir}: {e}")
        return None


def perform_credential_validation(
    target: str,
    password_task_paths: list[str],
    *,
    domain: str,
    username: str,
    password: str | None,
    hashes: str | None,
    aes_key: str | None,
    kerberos: bool,
    dc_ip: str | None,
    smb: Any | None = None,
    timeout: int = 60,
    debug: bool = False,
) -> dict[str, Any]:
    """
    Validate credentials for tasks via Task Scheduler RPC.

    Args:
        target: Target host
        password_task_paths: List of task paths to validate
        domain: Authentication domain
        username: Authentication username
        password: Password for authentication
        hashes: NTLM hashes
        aes_key: Kerberos AES key
        kerberos: Use Kerberos authentication
        dc_ip: Domain controller IP
        smb: Existing authenticated SMB session to reuse for the RPC pipe
        timeout: RPC/SMB connect timeout in seconds
        debug: Enable debug output

    Returns:
        Dict mapping task paths to TaskRunInfo results
    """
    from ..smb.task_rpc import CredentialStatus, TaskSchedulerRPC

    if not password_task_paths:
        info(f"{target}: No password-authenticated tasks found - skipping credential validation")
        return {}

    # Skip if using ccache-only Kerberos
    if kerberos and not password and not hashes and not aes_key:
        warn(f"{target}: Credential validation not supported with ccache-only Kerberos")
        return {}

    info(f"{target}: Querying Task Scheduler RPC for credential validation...")

    try:
        from ..utils.helpers import parse_ntlm_hashes

        lm_hash, nt_hash = parse_ntlm_hashes(hashes)

        rpc_client = TaskSchedulerRPC(
            target=target,
            domain=domain,
            username=username,
            password=password or "",
            lm_hash=lm_hash,
            nt_hash=nt_hash,
            aes_key=aes_key or "",
            kerberos=kerberos,
            dc_ip=dc_ip or "",
            smb=smb,
            timeout=timeout,
        )

        try:
            if not rpc_client.connect():
                warn(f"{target}: Failed to connect to Task Scheduler RPC")
                return {}

            results = rpc_client.validate_specific_tasks(password_task_paths)
        finally:
            try:
                rpc_client.disconnect()
            except Exception:
                if debug:
                    traceback.print_exc()

        if results:
            valid_count = sum(1 for r in results.values() if r.password_valid)
            invalid_count = sum(
                1 for r in results.values() if r.credential_status == CredentialStatus.INVALID
            )
            unknown_count = sum(
                1 for r in results.values() if r.credential_status == CredentialStatus.UNKNOWN
            )
            good(
                f"{target}: Validated {len(results)} password tasks "
                f"({valid_count} valid, {invalid_count} invalid, {unknown_count} unknown)"
            )
        else:
            info(f"{target}: No run info available for password tasks")

        return results

    except Exception as e:
        warn(f"{target}: Credential validation failed: {e}")
        if debug:
            traceback.print_exc()
        return {}


def perform_dpapi_looting(
    target: str,
    smb: Any,
    *,
    dpapi_key: str | None,
    backup_target_dir: str | None,
    task_files: list[tuple[str, bytes]] | None = None,
    debug: bool = False,
) -> tuple[list[Any], list[str]]:
    """
    Perform DPAPI credential looting (live or offline collection).

    Args:
        target: Target host
        smb: SMB connection
        dpapi_key: DPAPI key for live decryption (None for offline collection)
        backup_target_dir: Backup directory (for nested loot storage)
        task_files: Already-fetched (rel_path, xml_bytes) task payloads to avoid re-crawling
        debug: Enable debug output

    Returns:
        Tuple of (decrypted_creds, output_lines)
    """
    out_lines: list[str] = []
    decrypted_creds: list[Any] = []

    if dpapi_key:
        # Mode 1: Live decryption with DPAPI key
        try:
            from ..dpapi.looter import loot_credentials

            info(f"{target}: Starting DPAPI credential looting...")
            decrypted_creds = loot_credentials(smb, dpapi_key, task_files=task_files)
            decrypted_count = sum(1 for c in decrypted_creds if getattr(c, "password", None) is not None)
            protected_count = sum(1 for c in decrypted_creds if getattr(c, "credential_guard", False) is True)

            if decrypted_count:
                good(f"{target}: Successfully decrypted {decrypted_count} Task Scheduler credentials!")
            if protected_count:
                warn(
                    f"{target}: {protected_count} Task Scheduler credential(s) are protected by Credential Guard "
                    "and cannot be decrypted offline"
                )
            if not decrypted_count and not protected_count:
                info(f"{target}: No credentials decrypted (no matching masterkeys or no credential blobs found)")

        except Exception as e:
            warn(f"{target}: DPAPI credential looting failed: {e}")
            if debug:
                traceback.print_exc()
    else:
        # Mode 2: Offline collection without DPAPI key
        try:
            from ..dpapi.looter import collect_dpapi_files

            # Create loot directory structure
            # backup_target_dir points to raw_backups/<host>/tasks/
            # We need dpapi to go to raw_backups/<host>/dpapi_loot/
            if backup_target_dir:
                # Go up from tasks/ to host dir, then into dpapi_loot/
                host_backup_dir = os.path.dirname(backup_target_dir)
                loot_target_dir = os.path.join(host_backup_dir, "dpapi_loot")
            else:
                loot_base_dir = "dpapi_loot"
                loot_target_dir = os.path.join(loot_base_dir, target)

            os.makedirs(loot_target_dir, exist_ok=True)

            info(f"{target}: Collecting DPAPI files for offline decryption...")
            info(f"{target}: Saving to: {loot_target_dir}")

            stats = collect_dpapi_files(smb, loot_target_dir)

            good(f"{target}: Collected {stats['masterkeys']} masterkeys and {stats['credentials']} credential blobs")

            out_lines.extend([
                "",
                "=" * 80,
                "DPAPI FILES COLLECTED FOR OFFLINE DECRYPTION",
                "=" * 80,
                "",
                f"Output Directory : {loot_target_dir}",
                f"Masterkeys       : {stats['masterkeys']} files (in masterkeys/)",
                f"Credential Blobs : {stats['credentials']} files (in credentials/)",
                "",
                "NEXT STEPS:",
                "  1. Obtain DPAPI_SYSTEM userkey:",
                f"     nxc smb {target} -u <user> -p <pass> --lsa",
                "",
                "  2. Decrypt with the userkey:",
                f"     taskhound -t {target} -u <user> -p <pass> \\",
                "              --dpapi-key <dpapi_userkey>",
                "",
                f"See {os.path.join(loot_target_dir, 'README.txt')} for detailed instructions",
                "=" * 80,
                "",
            ])

        except Exception as e:
            warn(f"{target}: DPAPI file collection failed: {e}")
            if debug:
                traceback.print_exc()

    return decrypted_creds, out_lines


def prefetch_pwd_last_set(
    target: str,
    items: Sequence[tuple[Any, ...]],
    *,
    domain: str,
    dc_ip: str | None,
    username: str,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    aes_key: str | None,
    ldap_domain: str | None,
    ldap_user: str | None,
    ldap_password: str | None,
    ldap_hashes: str | None,
    no_ldap: bool,
    hv: Any,
    debug: bool = False,
) -> dict[str, Any]:
    """
    Pre-fetch pwdLastSet for all unique users via single LDAP batch query.

    Args:
        target: Target host (for logging)
        items: Sequence of (rel_path, xml_bytes) or pre-parsed
            (rel_path, xml_bytes, metadata) tuples
        domain: Domain for LDAP auth
        dc_ip: Domain controller IP
        username: LDAP auth username
        password: LDAP auth password
        hashes: LDAP auth hashes
        kerberos: Use Kerberos for LDAP
        aes_key: Kerberos AES key
        ldap_domain: Override domain for LDAP
        ldap_user: Override user for LDAP
        ldap_password: Override password for LDAP
        ldap_hashes: Override hashes for LDAP
        no_ldap: Disable LDAP queries
        hv: HighValueLoader instance
        debug: Enable debug output

    Returns:
        Dict mapping normalized username to pwdLastSet datetime
    """
    from ..parsers.task_xml import parse_task_xml
    from ..resolver import is_sid

    pwd_cache: dict[str, Any] = {}

    if no_ldap or (hv and hv.loaded):
        return pwd_cache

    # Collect unique runas users from all tasks with stored credentials.
    # Callers that already parsed the XML pass (rel_path, xml_bytes, meta)
    # so the metadata is reused instead of re-parsing.
    unique_users = set()
    for item in items:
        meta = item[2] if len(item) >= 3 else parse_task_xml(item[1])
        runas = meta.get("runas")
        if not runas:
            continue
        logon_type = (meta.get("logon_type") or "").strip().lower()
        # Only query users from tasks with stored credentials (skip SIDs)
        if logon_type == "password" and not is_sid(runas):
            unique_users.add(runas)

    if not unique_users:
        return pwd_cache

    info(f"{target}: Querying LDAP for password age data ({len(unique_users)} users)...")

    try:
        from ..auth.context import effective_ldap_creds
        from ..resolver import batch_get_user_attributes

        ldap_auth_domain, ldap_auth_user, ldap_auth_pass, ldap_auth_hashes = effective_ldap_creds(
            domain, username, password, hashes, ldap_domain, ldap_user, ldap_password, ldap_hashes
        )
        if not ldap_auth_domain:
            return pwd_cache

        results = batch_get_user_attributes(
            usernames=list(unique_users),
            domain=ldap_auth_domain,
            dc_ip=dc_ip,
            username=ldap_auth_user,
            password=ldap_auth_pass,
            hashes=ldap_auth_hashes,
            kerberos=kerberos,
            aes_key=aes_key,
            attributes=["pwdLastSet", "sAMAccountName"],
        )

        # Build cache: normalized_username -> pwdLastSet datetime
        for norm_user, attrs in results.items():
            pwd_last_set = attrs.get("pwdLastSet")
            if pwd_last_set:
                pwd_cache[norm_user] = pwd_last_set

        if pwd_cache:
            good(f"{target}: Retrieved password age data for {len(pwd_cache)} users")
        else:
            info(f"{target}: No password age data available from LDAP")

    except Exception as e:
        warn(f"{target}: LDAP batch query failed: {e}")
        if debug:
            traceback.print_exc()

    return pwd_cache


def prefetch_tier0_members(
    target: str,
    *,
    domain: str,
    dc_ip: str | None,
    username: str,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    aes_key: str | None,
    ldap_domain: str | None,
    ldap_user: str | None,
    ldap_password: str | None,
    ldap_hashes: str | None,
    no_ldap: bool,
    ldap_tier0: bool,
    hv: Any,
    debug: bool = False,
) -> dict[str, tuple[bool, list]]:
    """
    Pre-fetch Tier-0 group members via LDAP.

    Args:
        target: Target host (for logging)
        domain: Domain for LDAP auth
        dc_ip: Domain controller IP
        username: LDAP auth username
        password: LDAP auth password
        hashes: LDAP auth hashes
        kerberos: Use Kerberos for LDAP
        aes_key: Kerberos AES key
        ldap_domain: Override domain for LDAP
        ldap_user: Override user for LDAP
        ldap_password: Override password for LDAP
        ldap_hashes: Override hashes for LDAP
        no_ldap: Disable LDAP queries
        ldap_tier0: Enable Tier-0 lookup
        hv: HighValueLoader instance
        debug: Enable debug output

    Returns:
        Dict mapping username to (is_tier0, group_list) tuple
    """
    tier0_cache: dict[str, tuple[bool, list]] = {}

    if not ldap_tier0 or no_ldap or (hv and hv.loaded and hv.hv_users):
        return tier0_cache

    info(f"{target}: Fetching Tier-0 group members via LDAP (pre-flight)...")

    try:
        from ..auth.context import effective_ldap_creds
        from ..resolver import fetch_tier0_members

        ldap_auth_domain, ldap_auth_user, ldap_auth_pass, ldap_auth_hashes = effective_ldap_creds(
            domain, username, password, hashes, ldap_domain, ldap_user, ldap_password, ldap_hashes
        )
        if not ldap_auth_domain:
            return tier0_cache

        tier0_cache = fetch_tier0_members(
            domain=ldap_auth_domain,
            dc_ip=dc_ip,
            auth_username=ldap_auth_user,
            auth_password=ldap_auth_pass,
            hashes=ldap_auth_hashes,
            kerberos=kerberos,
            aes_key=aes_key,
        )

        if tier0_cache:
            good(f"{target}: Loaded {len(tier0_cache)} Tier-0 users from LDAP")
        else:
            info(f"{target}: No Tier-0 users found in domain")

    except Exception as e:
        warn(f"{target}: LDAP Tier-0 pre-flight failed: {e}")
        if debug:
            traceback.print_exc()

    return tier0_cache


def perform_service_enumeration(
    target: str,
    smb: Any,
    host: str,
    *,
    target_ip: str | None = None,
    computer_sid: str | None = None,
    local_accounts: set | None = None,
    credguard_status: bool | None = None,
    hv: Any | None = None,
    bh_connector: Any | None = None,
    no_ldap: bool = False,
    no_rpc: bool = False,
    domain: str | None = None,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    ldap_domain: str | None = None,
    ldap_user: str | None = None,
    ldap_password: str | None = None,
    ldap_hashes: str | None = None,
    pwd_cache: dict | None = None,
    tier0_cache: dict | None = None,
    match_bare_runas: bool = False,
    debug: bool = False,
) -> list[Any]:
    """
    Enumerate Windows services via SVCCTL RPC, resolve SIDs, and classify.

    Args:
        target: Target identifier (for logging)
        smb: Authenticated SMB connection
        host: Server FQDN
        target_ip: Original target IP
        computer_sid: Computer SID
        local_accounts: Known local account names (lowercase) from SAMR
        credguard_status: Credential Guard status for the host
        hv: HighValueLoader for privilege classification
        bh_connector: BloodHound connector for SID resolution
        no_ldap: Disable LDAP queries
        no_rpc: Disable RPC operations
        domain: Domain name for SID resolution
        dc_ip: Domain controller IP
        username/password/hashes/kerberos/aes_key: Auth for SID resolution
        ldap_domain/ldap_user/ldap_password/ldap_hashes: LDAP auth overrides
        pwd_cache: Pre-fetched pwdLastSet data
        tier0_cache: Pre-fetched Tier-0 membership data
        debug: Enable debug output

    Returns:
        List of ServiceRow instances for domain-account services
    """
    from ..classification import classify_service
    from ..models.service import ServiceRow
    from ..parsers.service_filter import filter_domain_services
    from ..smb.svcctl import enumerate_services

    try:
        raw_services = enumerate_services(smb, host)
    except Exception as e:
        warn(f"{target}: Service enumeration failed: {e}")
        if debug:
            traceback.print_exc()
        return []

    if not raw_services:
        info(f"{target}: No Win32 services found")
        return []

    # Filter to domain accounts only
    domain_services = filter_domain_services(raw_services, local_accounts=local_accounts)

    if not domain_services:
        info(f"{target}: No services running as domain accounts")
        return []

    good(f"{target}: Found {len(domain_services)} services running as domain accounts")

    # Build ServiceRow instances with SID resolution and classification
    rows = []
    for svc in domain_services:
        row = ServiceRow.from_svcctl(
            host=host,
            svc=svc,
            target_ip=target_ip,
            computer_sid=computer_sid,
        )
        row.credential_guard = credguard_status

        account = row.start_name or ""

        # NOTE: No SID resolution needed for services. Windows SCM rejects raw
        # SIDs as start_name — only DOMAIN\user, user@domain, or .\user are
        # valid. Classification and OpenGraph handle these formats directly.

        # Classify
        classify_service(
            row,
            account,
            hv=hv,
            pwd_cache=pwd_cache,
            tier0_cache=tier0_cache,
            match_bare_runas=match_bare_runas,
        )

        rows.append(row)

    # Summary counts
    tier0_count = sum(1 for r in rows if r.type == "TIER-0")
    priv_count = sum(1 for r in rows if r.type == "PRIV")
    if tier0_count or priv_count:
        good(f"{target}: Services classified — {tier0_count} TIER-0, {priv_count} PRIV, {len(rows) - tier0_count - priv_count} SERVICE")

    return rows


def _compute_gmsa_hmac(domain_netbios: str, account: str) -> str | None:
    """Compute the HMAC-SHA256 used in _SC_GMSA_ LSA key names.

    Windows computes: HMAC-SHA256(key=empty, msg=UTF16LE(UPPER(netbios_domain + account_without_$)))
    The resulting hex is nibble-swapped (low nibble first, then high).

    Reference: https://aadinternals.com/post/gmsa/
    """
    import hashlib
    import hmac as hmac_mod

    try:
        # Strip $ suffix and use NetBIOS domain name (not FQDN)
        clean_account = account.rstrip("$")
        gmsa_name = (domain_netbios + clean_account).upper()
        bin_hash = hmac_mod.new(
            bytes("", "latin-1"),
            msg=gmsa_name.encode("utf-16le"),
            digestmod=hashlib.sha256,
        ).digest()

        # Nibble-swapped hex encoding (Windows convention): low nibble before high
        hex_str = bin_hash.hex()
        return "".join(hex_str[i + 1] + hex_str[i] for i in range(0, len(hex_str), 2))
    except Exception:
        return None


def _match_gmsa_ntlm_hash(
    account: str,
    gmsa_credentials: Sequence[Any],
    default_netbios: str | None = None,
) -> str | None:
    """Match a gMSA account name against LSA-extracted gMSA credentials.

    Uses the ``DOMAIN\\`` prefix of the account as the NetBIOS domain when
    present, falling back to ``default_netbios``. Returns ``NTLM:<hash>`` for
    the first credential whose HMAC matches the account, otherwise None.
    """
    if "\\" in account:
        domain_part, _, account_name = account.partition("\\")
        netbios = domain_part.upper()
    else:
        if not default_netbios:
            return None
        netbios = default_netbios
        account_name = account

    expected_hmac = _compute_gmsa_hmac(netbios, account_name)
    if not expected_hmac:
        return None

    for gmsa_cred in gmsa_credentials:
        if gmsa_cred.gmsa_id == expected_hmac:
            return f"NTLM:{gmsa_cred.ntlm_hash}"
    return None


def _map_lsa_creds_to_service_rows(
    service_rows: list[Any],
    credentials: list[Any],
    target: str,
    gmsa_credentials: list[Any] | None = None,
    domain: str | None = None,
) -> None:
    """Map already-extracted LSA credentials to service rows (in-place).

    Used when LSA extraction was already performed earlier in process_target
    (for DPAPI key extraction). Avoids a second LSA extraction pass.

    Also maps gMSA NTLM hashes to gMSA service rows by computing the
    HMAC-SHA256 of the account name and matching against extracted IDs.
    """
    matched = 0

    def _account_name(value: str) -> str:
        return value.split("\\")[-1].lower() if "\\" in value else value.lower()

    # Pass 1: exact service-name matches win over account-only matches.
    for cred in credentials:
        if not cred.service_name:
            continue
        for row in service_rows:
            if row.is_gmsa or row.service_name != cred.service_name:
                continue
            if row.decrypted_password != cred.password:
                row.decrypted_password = cred.password
                matched += 1

    # Pass 2: map an account credential to every still-unmatched non-gMSA
    # service row running under that account (multiple services can share one
    # account, e.g. CORP\websvc).
    for cred in credentials:
        if not cred.account:
            continue
        cred_user = _account_name(cred.account)
        for row in service_rows:
            if row.is_gmsa or not row.start_name:
                continue
            if row.decrypted_password is not None:
                continue
            if _account_name(row.start_name) == cred_user:
                row.decrypted_password = cred.password
                matched += 1

    # Map gMSA NTLM hashes by computing HMAC from account name
    gmsa_matched = 0
    if gmsa_credentials and domain:
        # Derive NetBIOS domain name from FQDN (first component)
        # e.g., "ludus.domain" -> "LUDUS"
        netbios = netbios_from_fqdn(domain)

        for row in service_rows:
            if not row.is_gmsa or not row.start_name:
                continue

            ntlm = _match_gmsa_ntlm_hash(row.start_name, gmsa_credentials, netbios)
            if not ntlm:
                continue
            row.decrypted_password = ntlm
            row.reason = "[gMSA] NTLM hash extracted from LSA secrets"
            gmsa_matched += 1

    if matched:
        good(f"{target}: Matched {matched} LSA credential(s) to service accounts")
    if gmsa_matched:
        good(f"{target}: Matched {gmsa_matched} gMSA NTLM hash(es) to service accounts")


def sort_tasks_by_priority(lines: list[str]) -> list[str]:
    """
    Sort task blocks by priority: TIER-0 > PRIV > TASK.

    Task blocks are separated by headers like [TIER-0], [PRIV], [TASK].
    This function groups lines into blocks and sorts them by priority.

    Args:
        lines: List of output lines containing task blocks

    Returns:
        Sorted list of lines with TIER-0 tasks first, then PRIV, then TASK
    """
    if not lines:
        return lines

    # Group lines into task blocks (each block starts with a header like [TIER-0])
    blocks = []
    current_block: list[str] = []

    for line in lines:
        if line.startswith("\n[") and current_block:
            # Start of new block, save the previous one
            blocks.append(current_block)
            current_block = [line]
        else:
            current_block.append(line)

    # Don't forget the last block
    if current_block:
        blocks.append(current_block)

    # Define priority order
    def get_block_priority(block):
        if not block:
            return 3  # Unknown/default priority

        first_line = block[0]
        if "[TIER-0]" in first_line:
            return 0
        elif "[PRIV]" in first_line:
            return 1
        elif "[TASK]" in first_line:
            return 2
        else:
            return 3

    # Sort blocks by priority
    sorted_blocks = sorted(blocks, key=get_block_priority)

    # Flatten back to a single list
    result = []
    for block in sorted_blocks:
        result.extend(block)

    return result
