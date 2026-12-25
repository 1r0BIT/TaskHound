# LDAP utilities for TaskHound
#
# This module provides shared LDAP connection and query utilities
# used across TaskHound modules (LAPS, SID resolver, etc.)

import contextlib
import socket
import threading

from impacket.ldap import ldap as ldap_impacket

from .helpers import domain_to_base_dn, is_ipv4, parse_ntlm_hashes
from .logging import debug

# Thread-local LDAP/GC connection cache.
# Connections are keyed by target + credential tuple, so different credentials never
# share a session while repeated lookups reuse one bind per worker thread.
_connection_local = threading.local()


def _connection_cache() -> dict[tuple[object, ...], object]:
    cache = getattr(_connection_local, "cache", None)
    if cache is None:
        cache = {}
        _connection_local.cache = cache
    return cache


def _connection_cache_key(
    kind: str,
    dc_ip: str | None,
    domain: str,
    username: str,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    aes_key: str | None,
    dc_host: str | None,
    use_tcp: bool,
    nameserver: str | None,
) -> tuple[object, ...]:
    return (
        kind,
        dc_ip.lower() if isinstance(dc_ip, str) else dc_ip,
        domain.lower() if domain else "",
        username.lower() if username else "",
        password,
        hashes,
        bool(kerberos),
        aes_key,
        dc_host.lower() if dc_host else None,
        bool(use_tcp),
        nameserver.lower() if nameserver else None,
    )


def invalidate_ldap_connections(kind: str | None = None) -> None:
    """Drop cached LDAP/GC connections for the current thread.

    Args:
        kind: "ldap", "gc", or None to clear both.
    """
    cache = _connection_cache()
    if kind is None:
        cache.clear()
        return
    for key in [k for k in cache if k and k[0] == kind]:
        cache.pop(key, None)


def clear_ldap_connection_cache() -> None:
    """Clear all cached LDAP/GC connections for the current thread."""
    _connection_cache().clear()


def resolve_dc_hostname(dc_ip: str, domain: str, use_tcp: bool = False) -> str | None:
    """
    Resolve DC IP to hostname for Kerberos SPN construction.

    Tries multiple methods:
    1. DNS PTR lookup via DC itself (most reliable for AD environments)
    2. System reverse DNS lookup
    3. Construct from short name + domain

    Args:
        dc_ip: Domain controller IP address
        domain: Domain name (for constructing FQDN)
        use_tcp: Force DNS queries over TCP (required for SOCKS proxies)

    Returns:
        DC hostname (FQDN) or None if resolution fails
    """
    # A non-IPv4 value is already a hostname usable for the Kerberos SPN.
    if dc_ip and not is_ipv4(dc_ip):
        return dc_ip

    # Method 1: Try DNS PTR lookup using the DC as nameserver
    # This is most reliable in AD environments
    try:
        import dns.exception
        import dns.resolver
        import dns.reversename

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dc_ip]
        resolver.timeout = 3
        resolver.lifetime = 3

        rev_name = dns.reversename.from_address(dc_ip)
        # Force TCP if requested (required for SOCKS/proxychains)
        answers = resolver.resolve(rev_name, "PTR", tcp=use_tcp)
        if answers:
            hostname = str(answers[0]).rstrip(".")
            # If we got a short name, append the domain
            if hostname and "." not in hostname:
                hostname = f"{hostname}.{domain}"
            # Verify it's not just the domain name
            if hostname and hostname.lower() != domain.lower():
                return hostname
    except ImportError:
        pass  # dnspython not available
    except (TimeoutError, OSError, ValueError, dns.exception.DNSException):
        pass  # DNS lookup failed; fall back to system DNS

    # Method 2: System reverse DNS lookup
    try:
        hostname = socket.gethostbyaddr(dc_ip)[0]
        # Check if we got the domain name instead of the DC hostname
        if hostname and hostname.lower() != domain.lower():
            return hostname
    except OSError:
        pass

    # Method 3: Try socket.getfqdn
    try:
        hostname = socket.getfqdn(dc_ip)
        if hostname and hostname != dc_ip and hostname.lower() != domain.lower():
            return hostname
    except OSError:
        pass

    return None


def _get_cached_connection(cache_key: tuple[object, ...] | None) -> ldap_impacket.LDAPConnection | None:
    if cache_key is None:
        return None
    return _connection_cache().get(cache_key)  # type: ignore[return-value]


def _connect_ldap_with_fallback(
    *,
    label: str,
    error_prefix: str,
    host_label: str,
    server: str,
    domain: str,
    username: str,
    password: str | None,
    hashes: str | None,
    kerberos: bool,
    aes_key: str | None,
    explicit_kerberos_host: str | None,
    use_tcp: bool,
    connection_attempts: list[tuple[str, int, bool]],
    kerberos_url_includes_port: bool,
    use_cache: bool,
    cache_key: tuple[object, ...] | None,
) -> ldap_impacket.LDAPConnection:
    """Connect and authenticate to an LDAP endpoint, trying each attempt in order."""
    base_dn = domain_to_base_dn(domain)
    lmhash, nthash = parse_ntlm_hashes(hashes)

    # For Kerberos (or AES key auth), we need the server hostname for the SPN.
    kerberos_target = explicit_kerberos_host
    if (kerberos or aes_key) and not kerberos_target:
        kerberos_target = resolve_dc_hostname(server, domain, use_tcp=use_tcp)
        if kerberos_target:
            debug(f"{label}: Resolved {host_label} hostname for Kerberos SPN: {kerberos_target}")
        else:
            debug(f"{label}: Could not resolve {host_label} hostname, Kerberos may fail")
            kerberos_target = server

    last_error = None
    for protocol, port, use_ssl in connection_attempts:
        try:
            # For Kerberos (or AES key), use the hostname so the SPN is ldap/hostname
            # (never ldap/hostname:port). GC needs the port to disambiguate 3268/3269.
            if (kerberos or aes_key) and kerberos_target:
                ldap_url = (
                    f"{protocol}://{kerberos_target}:{port}"
                    if kerberos_url_includes_port
                    else f"{protocol}://{kerberos_target}"
                )
            else:
                ldap_url = f"{protocol}://{server}:{port}"
            debug(f"{label}: Attempting {protocol.upper()} connection to {ldap_url}")

            ldap_conn = ldap_impacket.LDAPConnection(
                ldap_url,
                baseDN=base_dn,
                dstIp=server,  # Always connect via IP
            )

            # AES key implies Kerberos authentication
            if kerberos or aes_key:
                # kdcHost is used for AS-REQ/TGS-REQ, not for SPN
                ldap_conn.kerberosLogin(
                    user=username,
                    password=password or "",
                    domain=domain,
                    lmhash=lmhash,
                    nthash=nthash,
                    aesKey=aes_key or "",
                    kdcHost=kerberos_target,
                )
            else:
                ldap_conn.login(
                    user=username,
                    password=password or "",
                    domain=domain,
                    lmhash=lmhash,
                    nthash=nthash,
                )

            debug(f"{label}: Successfully connected via {protocol.upper()}")
            if use_cache and cache_key is not None:
                _connection_cache()[cache_key] = ldap_conn
            return ldap_conn

        except Exception as e:
            error_str = str(e)
            debug(f"{label}: {protocol.upper()} connection failed: {error_str}")
            last_error = e

            # If it's a certificate error on the TLS port, try the plain protocol
            if use_ssl and ("certificate" in error_str.lower() or "ssl" in error_str.lower()):
                debug(f"{label}: SSL/certificate issue, trying plain {label}...")
                continue

            # If the DC requires signing/encryption, the TLS attempt should have worked;
            # don't waste time retrying the plain protocol.
            if "strongerAuthRequired" in error_str:
                debug(f"{label}: DC requires signing/encryption but TLS attempt also failed")
                break

            # For other errors, try next protocol
            continue

    # All attempts failed
    raise LDAPConnectionError(f"{error_prefix} connection failed: {last_error}")


def get_ldap_connection(
    dc_ip: str | None,
    domain: str,
    username: str,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    dc_host: str | None = None,
    use_tcp: bool = False,
    nameserver: str | None = None,
    timeout: int = 10,
    use_cache: bool = False,
) -> ldap_impacket.LDAPConnection:
    """
    Establish LDAP connection to domain controller.

    Tries LDAPS (port 636) first for secure connection, then falls back to
    LDAP (port 389) if LDAPS fails. This handles DCs that require channel
    binding or LDAP signing (strongerAuthRequired error).

    If dc_ip is not provided, attempts to discover DCs via DNS SRV records.

    Args:
        dc_ip: Domain controller IP address (optional - will auto-discover if not provided)
        domain: Domain name (FQDN format, e.g., "domain.local")
        username: Username for authentication
        password: Password (plaintext)
        hashes: NTLM hashes in LM:NT or NT format
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos (128-bit or 256-bit hex string)
        dc_host: DC hostname for Kerberos SPN (optional, will try to resolve)
        use_tcp: Force DNS queries over TCP (required for SOCKS proxies)
        nameserver: DNS server for lookups (defaults to dc_ip or system DNS)
        timeout: Timeout for DC discovery only (default: 10s). Note: actual LDAP
            connection uses OS-level TCP timeout (~75s on most systems) because
            impacket doesn't support per-connection timeouts.
        use_cache: Return a thread-local cached connection for identical targets
            and credentials. Callers that own and close the connection (e.g. LAPS
            queries) must leave this False (the default).

    Returns:
        LDAPConnection object

    Raises:
        LDAPConnectionError: If connection fails
    """
    from .dns import DEFAULT_LDAP_TIMEOUT, get_working_dc

    # Use provided timeout or default
    effective_timeout = timeout if timeout else DEFAULT_LDAP_TIMEOUT

    # NOTE: The timeout parameter only applies to DC discovery, not the LDAP connection.
    # We cannot use socket.setdefaulttimeout() because it breaks SSL connections
    # (causes WantReadError during handshake). impacket's LDAPConnection doesn't
    # support per-connection timeouts, so we rely on OS-level TCP timeout (~75s)
    # for unreachable DCs. The DC discovery phase tests port connectivity with
    # proper timeouts, so unreachable DCs should be filtered out before we get here.

    cache_key: tuple[object, ...] | None = None
    if use_cache:
        cache_key = _connection_cache_key(
            "ldap", dc_ip, domain, username, password, hashes, kerberos, aes_key,
            dc_host, use_tcp, nameserver,
        )
        cached = _get_cached_connection(cache_key)
        if cached is not None:
            debug(f"LDAP: Reusing cached connection for {domain} ({dc_ip or 'auto-discovered DC'})")
            return cached

    # If no DC IP provided, try to discover one
    if not dc_ip:
        # Use nameserver if provided, otherwise let discovery use system DNS
        effective_ns = nameserver
        dc_ip = get_working_dc(
            domain=domain,
            nameserver=effective_ns,
            use_tcp=use_tcp,
            timeout=effective_timeout,
        )
        if not dc_ip:
            raise LDAPConnectionError(
                f"Could not discover DC for domain {domain}. "
                "Specify --dc explicitly or check DNS configuration."
            )
        debug(f"LDAP: Auto-discovered DC: {dc_ip}")

    return _connect_ldap_with_fallback(
        label="LDAP",
        error_prefix="LDAP",
        host_label="DC",
        server=dc_ip,
        domain=domain,
        username=username,
        password=password,
        hashes=hashes,
        kerberos=kerberos,
        aes_key=aes_key,
        explicit_kerberos_host=dc_host,
        use_tcp=use_tcp,
        connection_attempts=[
            ("ldaps", 636, True),  # LDAPS with SSL
            ("ldap", 389, False),  # Plain LDAP (may fail with strongerAuthRequired)
        ],
        kerberos_url_includes_port=False,
        use_cache=use_cache,
        cache_key=cache_key,
    )


def enumerate_domain_computers_filtered(
    dc_ip: str | None,
    domain: str,
    username: str,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    ldap_filter: str | None = None,
    use_tcp: bool = False,
    include_dcs: bool = False,
    include_disabled: bool = False,
    stale_threshold: int = 60,
    nameserver: str | None = None,
) -> list[str]:
    """
    Enumerate domain computers with filtering support.

    Supports filtering by:
    - Disabled accounts (userAccountControl bit 0x2 = 2)
    - Stale accounts (pwdLastSet older than threshold)
    - Domain Controllers (userAccountControl bit 0x2000 = 8192)
    - Custom LDAP filter

    Args:
        dc_ip: Domain controller IP address
        domain: Domain name (FQDN format)
        username: Username for authentication
        password: Password (plaintext)
        hashes: NTLM hashes
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos
        ldap_filter: Additional LDAP filter
        use_tcp: Force DNS queries over TCP
        include_dcs: Include Domain Controllers (default: False)
        include_disabled: Include disabled accounts (default: False)
        stale_threshold: Exclude accounts with pwdLastSet older than this many days (0 to disable)
        nameserver: DNS server for DC discovery (defaults to system DNS)

    Returns:
        List of computer hostnames

    Raises:
        LDAPConnectionError: If connection fails
    """
    import time

    from impacket.ldap.ldapasn1 import SearchResultEntry

    # Connect to LDAP
    ldap_conn = get_ldap_connection(
        dc_ip=dc_ip,
        domain=domain,
        username=username,
        password=password,
        hashes=hashes,
        kerberos=kerberos,
        aes_key=aes_key,
        use_tcp=use_tcp,
        nameserver=nameserver,
        use_cache=True,
    )

    # Build search filter
    filters = ["(objectClass=computer)"]

    # Exclude Domain Controllers by default
    if not include_dcs:
        # userAccountControl bit 0x2000 (8192) = SERVER_TRUST_ACCOUNT (DC)
        filters.append("(!(userAccountControl:1.2.840.113556.1.4.803:=8192))")
        debug("LDAP: Excluding Domain Controllers")

    # Exclude disabled accounts by default
    if not include_disabled:
        # userAccountControl bit 0x2 (2) = ACCOUNTDISABLE
        filters.append("(!(userAccountControl:1.2.840.113556.1.4.803:=2))")
        debug("LDAP: Excluding disabled accounts")

    # Add custom LDAP filter
    if ldap_filter:
        filters.append(ldap_filter)
        debug(f"LDAP: Adding custom filter: {ldap_filter}")

    # Combine all filters
    search_filter = filters[0] if len(filters) == 1 else f"(&{''.join(filters)})"

    debug(f"LDAP: Enumerating computers with filter: {search_filter}")

    # Request attributes needed for filtering
    attributes = ["dNSHostName", "sAMAccountName", "pwdLastSet"]

    try:
        results = ldap_conn.search(
            searchFilter=search_filter,
            attributes=attributes,
            sizeLimit=0,
        )
    except Exception as e:
        invalidate_ldap_connections("ldap")
        raise LDAPConnectionError(f"LDAP search failed: {e}") from e

    # Calculate stale threshold in Windows FILETIME
    # Windows FILETIME: 100-nanosecond intervals since Jan 1, 1601
    # Unix epoch is 11644473600 seconds after 1601
    now_ts = int(time.time())
    stale_cutoff_ts = now_ts - (stale_threshold * 86400) if stale_threshold > 0 else 0
    # Convert to Windows FILETIME (100-ns intervals)
    stale_cutoff_filetime = (stale_cutoff_ts + 11644473600) * 10000000 if stale_cutoff_ts else 0

    computers = []
    stats = {"total": 0, "stale": 0}

    for result in results:
        if not isinstance(result, SearchResultEntry):
            continue

        stats["total"] += 1

        # Extract attributes
        dns_hostname = None
        sam_name = None
        pwd_last_set = None

        for attr in result["attributes"]:
            attr_type = str(attr["type"])
            if attr["vals"]:
                attr_value = str(attr["vals"][0])

                if attr_type.lower() == "dnshostname":
                    dns_hostname = attr_value
                elif attr_type.lower() == "samaccountname":
                    sam_name = attr_value
                elif attr_type.lower() == "pwdlastset":
                    with contextlib.suppress(ValueError, TypeError):
                        pwd_last_set = int(attr_value)

        # Filter stale accounts
        if stale_threshold > 0 and pwd_last_set and pwd_last_set < stale_cutoff_filetime:
            stats["stale"] += 1
            continue

        # Build hostname
        if dns_hostname:
            computers.append(dns_hostname)
        elif sam_name:
            hostname = sam_name.rstrip("$")
            computers.append(f"{hostname}.{domain}")

    debug(f"LDAP: Found {len(computers)} computers ({stats['total']} total, {stats['stale']} stale filtered)")
    return computers


def get_global_catalog_connection(
    gc_server: str | None,
    domain: str,
    username: str,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    use_tcp: bool = False,
    nameserver: str | None = None,
    timeout: int = 10,
    use_cache: bool = False,
) -> ldap_impacket.LDAPConnection:
    """
    Establish connection to Global Catalog server.

    Global Catalog is an LDAP service that contains a partial replica of ALL
    objects in the AD forest. It runs on ports 3268 (GC) and 3269 (GC-SSL).
    Any DC can be a GC server - we discover one via DNS SRV records.

    Use this for resolving SIDs from OTHER domains in the SAME forest, where
    local LDAP (port 389) cannot find them because they're in different partitions.

    Args:
        gc_server: Global Catalog server IP (optional - will auto-discover if not provided)
        domain: Forest root domain name (FQDN format)
        username: Username for authentication
        password: Password (plaintext)
        hashes: NTLM hashes in LM:NT or NT format
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos
        use_tcp: Force DNS queries over TCP (required for SOCKS proxies)
        nameserver: DNS server for lookups
        timeout: Timeout for GC discovery
        use_cache: Return a thread-local cached connection for identical targets
            and credentials

    Returns:
        LDAPConnection object connected to Global Catalog

    Raises:
        LDAPConnectionError: If connection fails
    """
    from .dns import get_working_gc

    cache_key: tuple[object, ...] | None = None
    if use_cache:
        cache_key = _connection_cache_key(
            "gc", gc_server, domain, username, password, hashes, kerberos, aes_key,
            None, use_tcp, nameserver,
        )
        cached = _get_cached_connection(cache_key)
        if cached is not None:
            debug(f"GC: Reusing cached connection for {domain} ({gc_server or 'auto-discovered GC'})")
            return cached

    # If no GC server provided, discover one via DNS
    if not gc_server:
        effective_ns = nameserver
        gc_server = get_working_gc(
            domain=domain,
            nameserver=effective_ns,
            use_tcp=use_tcp,
            timeout=timeout,
        )
        if not gc_server:
            raise LDAPConnectionError(
                f"Could not discover Global Catalog for forest {domain}. "
                "No GC servers found or all unreachable."
            )
        debug(f"GC: Auto-discovered Global Catalog server: {gc_server}")

    return _connect_ldap_with_fallback(
        label="GC",
        error_prefix="Global Catalog",
        host_label="GC",
        server=gc_server,
        domain=domain,
        username=username,
        password=password,
        hashes=hashes,
        kerberos=kerberos,
        aes_key=aes_key,
        explicit_kerberos_host=None,
        use_tcp=use_tcp,
        connection_attempts=[
            ("ldaps", 3269, True),  # GC-SSL
            ("ldap", 3268, False),  # Plain GC
        ],
        kerberos_url_includes_port=True,
        use_cache=use_cache,
        cache_key=cache_key,
    )


class LDAPConnectionError(Exception):
    """Failed to connect to domain controller via LDAP"""

    pass
