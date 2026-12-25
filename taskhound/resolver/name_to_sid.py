# Name to SID Resolution Chain
#
# Resolves hostnames and usernames to Windows SIDs.
# Simpler chain than SID→Name because names are typically in the local domain.
#
# Resolution Chain:
#   Tier 1: Cache lookup
#   Tier 2: BloodHound data (for computers)
#   Tier 3: LDAP query (objectSid attribute)
#


from typing import Any

from ..utils.logging import debug, status
from .backends.ldap import (
    NAME_TO_SID_CACHE_CATEGORY,
    batch_resolve_computers_to_sid,
    build_name_cache_key,
)


def resolve_name_to_sid(
    name: str,
    domain: str,
    is_computer: bool = False,
    hv_loader: Any | None = None,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
) -> str | None:
    """
    Resolve a username or computer name to its SID.

    Resolution order:
        1. BloodHound data (if hv_loader provided)
        2. Cache lookup
        3. LDAP query

    Args:
        name: Computer name (without domain) or username
        domain: Domain name (e.g., "corp.local")
        is_computer: True if resolving a computer account, False for user
        hv_loader: HighValueLoader with BloodHound data (optional)
        dc_ip: Domain controller IP address
        username: LDAP authentication username
        password: LDAP authentication password
        hashes: NTLM hashes for pass-the-hash
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos authentication (128 or 256 bit)

    Returns:
        SID string (e.g., "S-1-5-21-..."), None if resolution fails
    """
    from ..utils.cache_manager import get_cache

    if not name:
        return None

    # Normalize computer name (strip $ suffix and domain parts)
    lookup_name = name.upper()
    if is_computer:
        lookup_name = lookup_name.rstrip("$")
        if "." in lookup_name:
            lookup_name = lookup_name.split(".")[0]

    cache = get_cache()
    cache_key = build_name_cache_key(name, domain, is_computer)

    # Tier 1: Check cache
    if cache:
        cached = cache.get(NAME_TO_SID_CACHE_CATEGORY, cache_key)
        if cached:
            debug(f"[Name→SID] Cache hit: {lookup_name} → {cached}")
            return cached

    # Tier 2: BloodHound data (for computers)
    if hv_loader and is_computer:
        if hasattr(hv_loader, "loaded") and hv_loader.loaded:
            if hasattr(hv_loader, "hv_computers") and hv_loader.hv_computers:
                # Try with $ suffix (how BH stores computer names)
                sid = hv_loader.hv_computers.get(f"{lookup_name}$")
                if not sid:
                    # Try without $ suffix
                    sid = hv_loader.hv_computers.get(lookup_name)
                if sid:
                    debug(f"[Name→SID] BloodHound hit: {lookup_name} → {sid}")
                    if cache:
                        cache.set(NAME_TO_SID_CACHE_CATEGORY, cache_key, sid)
                    return sid

    # Tier 3: LDAP query
    from .backends.ldap import resolve_name_to_sid_via_ldap

    sid = resolve_name_to_sid_via_ldap(
        name=name,
        domain=domain,
        is_computer=is_computer,
        dc_ip=dc_ip,
        username=username,
        password=password,
        hashes=hashes,
        kerberos=kerberos,
        aes_key=aes_key,
    )

    if sid and cache:
        cache.set(NAME_TO_SID_CACHE_CATEGORY, cache_key, sid)

    return sid


def prefetch_computer_sids(
    targets: list[str],
    domain: str,
    hv_loader: Any | None = None,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    ldap_domain: str | None = None,
    ldap_user: str | None = None,
    ldap_password: str | None = None,
    ldap_hashes: str | None = None,
    aes_key: str | None = None,
) -> dict[str, str]:
    """
    Batch pre-fetch computer SIDs for known targets before scanning begins.

    This function efficiently resolves computer SIDs for all targets upfront,
    using BloodHound data first (instant) and falling back to LDAP only for
    computers not found in BloodHound. Results are cached for the scan.

    Fallback order:
    1. BloodHound data (if hv_loader provided with hv_computers)
    2. Cache (check if already resolved)
    3. Batch LDAP query for remaining computers

    Args:
        targets: List of target hostnames (FQDN or short names)
        domain: Domain name (e.g., "corp.local") - main auth domain
        hv_loader: HighValueLoader with BloodHound data (optional)
        dc_ip: Domain controller IP address
        username: Main authentication username
        password: Main authentication password
        hashes: Main authentication NTLM hashes
        kerberos: Use Kerberos authentication
        ldap_domain: Override domain for LDAP queries (takes precedence)
        ldap_user: Override username for LDAP queries (takes precedence)
        ldap_password: Override password for LDAP queries (takes precedence)
        ldap_hashes: Override NTLM hashes for LDAP queries (takes precedence)
        aes_key: AES key for Kerberos authentication (128 or 256 bit)

    Returns:
        Dict mapping normalized hostname -> SID for all resolved targets
    """
    from ..auth.context import effective_ldap_creds
    from ..utils.cache_manager import get_cache
    from ..utils.helpers import is_ipv4

    if not targets:
        return {}

    resolved: dict[str, str] = {}
    cache = get_cache()

    effective_domain, effective_user, effective_password, effective_hashes = effective_ldap_creds(
        domain, username, password, hashes, ldap_domain, ldap_user, ldap_password, ldap_hashes
    )
    # Cache keys use the effective LDAP domain so a later lookup that passes
    # --ldap-domain finds the same entry that prefetch wrote.
    cache_domain = effective_domain or domain

    # Normalize all target names
    normalized_targets: dict[str, str] = {}
    for target in targets:
        # Skip IP addresses - they can't be resolved to SIDs
        if is_ipv4(target):
            continue

        # Strip domain suffix and normalize to uppercase
        hostname = target.upper().rstrip("$")
        if "." in hostname:
            hostname = hostname.split(".")[0]
        if hostname:
            normalized_targets[hostname] = target

    if not normalized_targets:
        return {}

    # Step 1: Check BloodHound data first (instant lookups)
    bh_hits = 0
    if hv_loader and hasattr(hv_loader, "hv_computers") and hv_loader.hv_computers:
        hv_computers = hv_loader.hv_computers
        for hostname in normalized_targets:
            sid = hv_computers.get(f"{hostname}$") or hv_computers.get(hostname)
            if sid:
                resolved[hostname] = sid
                bh_hits += 1
                if cache:
                    cache.set(
                        NAME_TO_SID_CACHE_CATEGORY,
                        build_name_cache_key(hostname, cache_domain, True),
                        sid,
                    )

        if bh_hits > 0:
            status(f"[SID Prefetch] {bh_hits} computer SIDs from BloodHound")

    # Step 2: Check cache for remaining
    cache_hits = 0
    remaining: list[str] = []
    for hostname in normalized_targets:
        if hostname in resolved:
            continue

        cached_sid = None
        if cache:
            cache_key = build_name_cache_key(hostname, cache_domain, True)
            cached_sid = cache.get(NAME_TO_SID_CACHE_CATEGORY, cache_key)
        if cached_sid:
            resolved[hostname] = cached_sid
            cache_hits += 1
        else:
            remaining.append(hostname)

    if cache_hits > 0:
        debug(f"Pre-fetch: {cache_hits} computer SIDs from cache")

    # Step 3: Batch LDAP query for remaining (if credentials available).
    # Use LDAP-specific credentials if provided, otherwise fall back to main credentials.
    # FQDN must have at least two non-empty parts (e.g., "domain.local", not just ".")
    auth_available = bool(
        effective_password or effective_hashes or kerberos or aes_key
    )
    if (
        remaining
        and effective_domain
        and "." in effective_domain
        and len(effective_domain) > 2
        and effective_user
        and auth_available
    ):
        debug(f"Pre-fetch: Querying LDAP for {len(remaining)} remaining computers")
        batch_results = batch_resolve_computers_to_sid(
            hostnames=remaining,
            domain=effective_domain,
            dc_ip=dc_ip,
            username=effective_user,
            password=effective_password,
            hashes=effective_hashes,
            kerberos=kerberos,
            aes_key=aes_key,
        )
        resolved.update(batch_results)

        ldap_resolved = len(batch_results)
        if ldap_resolved > 0:
            status(f"[SID Prefetch] {ldap_resolved} computer SIDs from LDAP")

    # Log results
    total_resolved = len(resolved)
    total_targets = len(normalized_targets)
    if total_resolved < total_targets:
        unresolved = total_targets - total_resolved
        debug(f"Pre-fetch: {unresolved} computers could not be resolved to SIDs")

    return resolved
