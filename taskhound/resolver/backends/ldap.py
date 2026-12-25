# LDAP Backend
#
# Resolution via LDAP queries to domain controllers (port 389/636).

import socket
from datetime import UTC, datetime
from typing import Any

from impacket.ldap import ldapasn1 as ldapasn1_impacket

from ...utils.cache_manager import get_cache
from ...utils.helpers import domain_to_base_dn
from ...utils.ldap import (
    LDAPConnectionError,
    get_ldap_connection,
    invalidate_ldap_connections,
)
from ...utils.logging import debug, info, warn
from ..constants import binary_to_sid, sid_to_binary

# Shared cache category/key for name -> SID lookups. Both name_to_sid.py and the
# LDAP backend use these helpers so a hit written under one path is visible to
# every other path (including prefetch under --ldap-domain).
NAME_TO_SID_CACHE_CATEGORY = "name_to_sid"
_LDAP_BATCH_SIZE = 20


def build_name_cache_key(name: str, domain: str | None, is_computer: bool = False) -> str:
    """Build the normalized cache key for a name -> SID lookup."""
    lookup_name = name.upper()
    if is_computer:
        lookup_name = lookup_name.rstrip("$")
        if "." in lookup_name:
            lookup_name = lookup_name.split(".")[0]
    return f"name:{lookup_name}:{domain.upper() if domain else 'LOCAL'}"


def resolve_sid_via_ldap(
    sid: str,
    domain: str,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
) -> str | None:
    """
    Resolve a SID to a username using LDAP queries to a domain controller.

    This function attempts to query Active Directory via LDAP to resolve a SID to a username.
    It uses the provided credentials for authentication and supports both NTLM and Kerberos.

    Args:
        sid: The Windows SID to resolve (e.g., "S-1-5-21-...")
        domain: The domain name (e.g., "corp.local")
        dc_ip: Domain controller IP address (optional, will try to resolve from domain if not provided)
        username: LDAP authentication username (can be different from the SID being resolved)
        password: LDAP authentication password
        hashes: NTLM hashes for pass-the-hash (format: lm:nt or just nt)
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos authentication (128 or 256 bit)

    Returns:
        The resolved username (sAMAccountName), None if resolution fails
    """
    try:
        debug(f"Attempting LDAP resolution for SID: {sid}")

        if not username or not (password or hashes or kerberos or aes_key):
            debug("No valid credentials provided for LDAP SID resolution")
            return None

        # Validate domain - must be non-empty and contain at least one dot for LDAP DN construction
        if not domain or len(domain) < 3 or "." not in domain:
            debug(f"Invalid domain '{domain}' for LDAP SID resolution - must be FQDN")
            return None

        # Convert SID to binary format for LDAP search
        binary_sid = sid_to_binary(sid)
        if not binary_sid:
            warn(f"Could not convert SID {sid} to binary format")
            return None

        # Get LDAP connection using shared utility (handles DC discovery if dc_ip is None)
        try:
            conn = get_ldap_connection(
                dc_ip=dc_ip,
                domain=domain,
                username=username,
                password=password,
                hashes=hashes,
                kerberos=kerberos,
                aes_key=aes_key,
                use_cache=True,
            )
        except LDAPConnectionError as e:
            warn(f"Failed to connect to LDAP server {dc_ip} for SID resolution: {e}")
            return None

        # Build search base DN from domain
        base_dn = domain_to_base_dn(domain)
        debug(f"Using LDAP base DN: {base_dn}")

        # Create search filter using string SID format
        # Impacket's LDAP implementation handles string SIDs correctly
        # but does NOT handle binary-escaped \xx format
        search_filter = f"(objectSid={sid})"
        debug(f"LDAP search filter: {search_filter}")

        # Perform the search
        try:
            search_results = conn.search(
                searchBase=base_dn,
                searchFilter=search_filter,
                attributes=["sAMAccountName", "name", "displayName", "objectClass"],
                searchControls=None,
            )

            if search_results:
                for entry in search_results:
                    if isinstance(entry, ldapasn1_impacket.SearchResultEntry):
                        attributes = {}
                        for attribute in entry["attributes"]:
                            attr_name = str(attribute["type"])
                            attr_vals = [str(val) for val in attribute["vals"]]
                            attributes[attr_name] = attr_vals[0] if len(attr_vals) == 1 else attr_vals

                        # Try different name attributes in order of preference
                        sam_account_name = attributes.get("sAMAccountName")
                        display_name = attributes.get("displayName")
                        name = attributes.get("name")

                        username_resolved = sam_account_name or display_name or name

                        if username_resolved:
                            info(f"Resolved SID {sid} to {username_resolved} via LDAP")
                            if isinstance(username_resolved, list):
                                username_resolved = username_resolved[0]
                            return username_resolved.strip()
                        else:
                            debug(f"No usable name attribute found in LDAP entry for SID {sid}")
            else:
                debug(f"No LDAP entries found for SID {sid}")

        except Exception as e:
            warn(f"LDAP search error during SID resolution: {e}")
            invalidate_ldap_connections("ldap")
            return None

        return None

    except Exception as e:
        warn(f"Unexpected error during LDAP SID resolution: {e}")
        debug(f"Full traceback: {e}", exc_info=True)
        return None


def resolve_name_to_sid_via_ldap(
    name: str,
    domain: str,
    is_computer: bool = False,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
) -> str | None:
    """
    Resolve a computer name or username to its SID using LDAP.
    Results are cached persistently to avoid redundant LDAP queries.

    Args:
        name: Computer name (without domain) or username (USER@DOMAIN.TLD format or just USER)
        domain: Domain name (e.g., "corp.local")
        is_computer: True if resolving a computer account, False for user
        dc_ip: Domain controller IP address (optional, will try to resolve if not provided)
        username: LDAP authentication username (can be different from the name being resolved)
        password: LDAP authentication password
        hashes: NTLM hashes for pass-the-hash (format: lm:nt or just nt)
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos authentication (128 or 256 bit)

    Returns:
        SID string (e.g., "S-1-5-21-..."), None if resolution fails
    """
    # Check cache first (before any processing)
    cache = get_cache()
    cache_key = build_name_cache_key(name, domain, is_computer)

    if cache:
        cached_sid = cache.get(NAME_TO_SID_CACHE_CATEGORY, cache_key)
        if cached_sid:
            debug(f"Cache hit for {name}: {cached_sid}")
            return cached_sid

    # Validate domain - must be non-empty and contain at least one dot for LDAP DN construction
    if not domain or len(domain) < 3 or "." not in domain:
        debug(f"Invalid domain '{domain}' for LDAP resolution - must be FQDN (e.g., 'corp.local')")
        return None

    try:
        # Extract just the name part if it's in USER@DOMAIN format
        search_name = name
        if "@" in name and not is_computer:
            search_name = name.split("@")[0]

        # For computers, strip the trailing $ if present
        if is_computer and search_name.endswith("$"):
            search_name = search_name[:-1]

        # For computers, also strip the domain suffix (FQDN -> hostname)
        if is_computer and "." in search_name:
            search_name = search_name.split(".")[0]

        # If no DC IP provided, try to resolve it
        if not dc_ip:
            try:
                dc_ip = socket.gethostbyname(domain)
                debug(f"Resolved domain {domain} to DC IP: {dc_ip}")
            except socket.gaierror:
                warn(f"Could not resolve domain {domain} to IP address")
                return None

        # Get LDAP connection using shared utility
        if not username:
            debug("No username provided for LDAP name resolution")
            return None
        try:
            conn = get_ldap_connection(
                dc_ip=dc_ip,
                domain=domain,
                username=username,
                password=password,
                hashes=hashes,
                kerberos=kerberos,
                aes_key=aes_key,
                use_cache=True,
            )
        except LDAPConnectionError as e:
            warn(f"Failed to connect to LDAP server for name resolution: {e}")
            return None

        debug(f"Successfully bound to LDAP server {dc_ip}")

        # Build search base DN from domain
        base_dn = domain_to_base_dn(domain)
        debug(f"Using LDAP base DN: {base_dn}")

        # Create search filter based on object type
        if is_computer:
            search_filter = f"(&(objectClass=computer)(cn={search_name}))"
        else:
            if "@" in name:
                search_filter = f"(&(objectClass=user)(|(userPrincipalName={name})(samAccountName={search_name})))"
            else:
                search_filter = f"(&(objectClass=user)(samAccountName={search_name}))"

        debug(f"LDAP search filter: {search_filter}")

        # Perform the search
        try:
            search_results = conn.search(
                searchBase=base_dn,
                searchFilter=search_filter,
                attributes=["objectSid", "sAMAccountName", "cn"],
                searchControls=None,
            )

            if search_results:
                for entry in search_results:
                    if isinstance(entry, ldapasn1_impacket.SearchResultEntry):
                        attributes: dict[str, Any] = {}
                        for attribute in entry["attributes"]:
                            attr_name = str(attribute["type"])
                            # objectSid is binary, keep as bytes
                            if attr_name.lower() == "objectsid":
                                raw_vals: list[bytes | str] = [bytes(val) for val in attribute["vals"]]
                            else:
                                raw_vals = [str(val) for val in attribute["vals"]]
                            attributes[attr_name] = raw_vals[0] if len(raw_vals) == 1 else raw_vals

                        # Extract the binary objectSid
                        binary_sid_data = attributes.get("objectSid")

                        if binary_sid_data and isinstance(binary_sid_data, bytes):
                            sid_string = binary_to_sid(binary_sid_data)

                            if sid_string:
                                account_name = attributes.get("sAMAccountName") or attributes.get("cn") or name
                                info(f"Resolved {account_name} to SID {sid_string} via LDAP")
                                if cache:
                                    cache.set(NAME_TO_SID_CACHE_CATEGORY, cache_key, sid_string)
                                return sid_string
                            else:
                                debug(f"Failed to convert binary SID to string for {name}")
                        else:
                            debug(f"No objectSid attribute found in LDAP entry for {name}")
            else:
                debug(f"No LDAP entries found for {name}")

        except Exception as e:
            warn(f"LDAP search error during name→SID resolution: {e}")
            invalidate_ldap_connections("ldap")
            return None

        return None

    except Exception as e:
        warn(f"Unexpected error during LDAP name→SID resolution: {e}")
        debug(f"Full traceback: {e}", exc_info=True)
        return None


def batch_resolve_computers_to_sid(
    hostnames: list[str],
    domain: str,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    batch_size: int = _LDAP_BATCH_SIZE,
) -> dict[str, str]:
    """
    Resolve multiple computer hostnames to SIDs using chunked OR LDAP filters.

    Uses one connection for all chunks and the shared name->SID cache category
    so prefetch and resolve_name_to_sid() share cache entries.

    Args:
        hostnames: Computer hostnames (short names or FQDNs)
        domain: Domain name (FQDN format)
        dc_ip: Domain controller IP address
        username: LDAP authentication username
        password: LDAP authentication password
        hashes: NTLM hashes for pass-the-hash
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos authentication
        batch_size: Maximum number of names per OR filter

    Returns:
        Dict mapping normalized uppercase hostname -> SID
    """
    if not hostnames:
        return {}

    if not domain or len(domain) < 3 or "." not in domain:
        debug(f"Invalid domain '{domain}' for batch computer SID lookup - must be FQDN")
        return {}

    if not username or not (password or hashes or kerberos or aes_key):
        debug("No valid credentials provided for batch computer SID lookup")
        return {}

    requested: dict[str, str] = {}
    for host in hostnames:
        if not host:
            continue
        normalized = host.upper().rstrip("$")
        if "." in normalized:
            normalized = normalized.split(".")[0]
        if normalized:
            requested[normalized] = normalized

    if not requested:
        return {}

    cache = get_cache()
    results: dict[str, str] = {}
    remaining: list[str] = []

    for normalized in requested:
        cached = (
            cache.get(NAME_TO_SID_CACHE_CATEGORY, build_name_cache_key(normalized, domain, True))
            if cache
            else None
        )
        if cached:
            results[normalized] = cached
        else:
            remaining.append(normalized)

    if not remaining:
        return results

    try:
        conn = get_ldap_connection(
            dc_ip=dc_ip,
            domain=domain,
            username=username,
            password=password,
            hashes=hashes,
            kerberos=kerberos,
            aes_key=aes_key,
            use_cache=True,
        )
    except LDAPConnectionError as e:
        warn(f"LDAP connection failed for batch computer SID lookup: {e}")
        return results

    base_dn = domain_to_base_dn(domain)
    chunk_size = max(1, batch_size)
    attributes = ["objectSid", "sAMAccountName", "cn"]

    for i in range(0, len(remaining), chunk_size):
        batch = remaining[i:i + chunk_size]
        name_filters = "".join(
            f"(cn={name})(sAMAccountName={name}$)" for name in batch
        )
        search_filter = f"(&(objectClass=computer)(|{name_filters}))"
        debug(f"LDAP batch computer SID query for {len(batch)} hosts")

        try:
            search_results = conn.search(
                searchBase=base_dn,
                searchFilter=search_filter,
                attributes=attributes,
                searchControls=None,
            )
        except Exception as e:
            warn(f"LDAP batch computer search error: {e}")
            invalidate_ldap_connections("ldap")
            break

        if not search_results:
            continue

        for entry in search_results:
            if not isinstance(entry, ldapasn1_impacket.SearchResultEntry):
                continue

            sam_name: str | None = None
            cn_name: str | None = None
            sid_string: str | None = None

            for attribute in entry["attributes"]:
                attr_type = str(attribute["type"]).lower()
                vals = attribute["vals"]
                if not vals:
                    continue
                if attr_type == "samaccountname":
                    sam_name = str(vals[0]).upper().rstrip("$")
                elif attr_type == "cn":
                    cn_name = str(vals[0]).upper().rstrip("$")
                elif attr_type == "objectsid":
                    try:
                        raw_value = vals[0]
                        binary_sid_data = (
                            raw_value.asOctets() if hasattr(raw_value, "asOctets") else bytes(raw_value)
                        )
                        sid_string = binary_to_sid(binary_sid_data)
                    except (ValueError, TypeError, AttributeError):
                        sid_string = None

            if not sid_string:
                continue

            matches = {n for n in (sam_name, cn_name) if n and n in requested}
            for normalized in matches:
                results[normalized] = sid_string
                if cache:
                    cache.set(
                        NAME_TO_SID_CACHE_CATEGORY,
                        build_name_cache_key(normalized, domain, True),
                        sid_string,
                    )

    info(f"Resolved {len(results)} computer SIDs via LDAP batch lookup")
    return results


def _filetime(attr_vals: list[str]) -> datetime | None:
    """Convert a Windows FILETIME LDAP attribute value to an aware datetime."""
    try:
        filetime = int(attr_vals[0]) if attr_vals else 0
        if filetime > 0:
            unix_ts = (filetime - 116444736000000000) / 10000000
            return datetime.fromtimestamp(unix_ts, tz=UTC)
    except (ValueError, OSError):
        pass
    return None


def _decode_cached_datetime(value: Any) -> Any:
    """Decode a cached timestamp (epoch seconds or ISO-8601) back to a UTC datetime."""
    if isinstance(value, bool):
        return value
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return value
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return value
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    return value


def batch_get_user_attributes(
    usernames: list[str],
    domain: str,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    aes_key: str | None = None,
    attributes: list[str] | None = None,
) -> dict[str, dict]:
    """
    Batch query LDAP for user attributes (pwdLastSet, etc.).

    Results are cached in both session memory and persistent SQLite cache.
    Uses a single LDAP connection for all queries (efficient batching).

    Args:
        usernames: List of usernames to query (DOMAIN\\user or just user format)
        domain: Domain name (FQDN format, e.g., "domain.local")
        dc_ip: Domain controller IP address
        username: LDAP authentication username
        password: LDAP authentication password
        hashes: NTLM hashes for pass-the-hash
        kerberos: Use Kerberos authentication
        aes_key: AES key for Kerberos authentication (128 or 256 bit)
        attributes: List of attributes to fetch (default: pwdLastSet, lastLogon)

    Returns:
        Dictionary mapping normalized username (lowercase, no domain) to attribute dict
    """
    if not usernames:
        return {}

    if attributes is None:
        attributes = ["pwdLastSet", "lastLogon", "sAMAccountName", "objectSid"]

    # Normalize usernames - extract just the username part
    users_to_query = set()
    username_mapping = {}
    for user in usernames:
        if not user:
            continue
        normalized = user.split("\\")[-1].lower() if "\\" in user else user.lower()
        users_to_query.add(normalized)
        username_mapping[user] = normalized

    if not users_to_query:
        return {}

    # Validate domain
    if not domain or len(domain) < 3 or "." not in domain:
        debug(f"Invalid domain '{domain}' for batch user attribute lookup - must be FQDN")
        return {}

    # Check cache first
    cache = get_cache()
    results = {}
    users_needing_query = []

    for norm_user in users_to_query:
        cached = cache.get("user_attrs", norm_user) if cache else None
        if cached:
            if isinstance(cached, dict):
                cached = dict(cached)
                for attr in ("pwdLastSet", "lastLogon"):
                    if attr in cached:
                        cached[attr] = _decode_cached_datetime(cached[attr])
            results[norm_user] = cached
            debug(f"Cache hit for user attributes: {norm_user}")
        else:
            users_needing_query.append(norm_user)

    if not users_needing_query:
        debug(f"All {len(results)} user attribute lookups satisfied from cache")
        return results

    debug(f"Querying LDAP for {len(users_needing_query)} users (cached: {len(results)})")

    if not username:
        debug("No username provided for batch user attribute lookup")
        return results

    try:
        conn = get_ldap_connection(
            dc_ip=dc_ip,
            domain=domain,
            username=username,
            password=password,
            hashes=hashes,
            kerberos=kerberos,
            aes_key=aes_key,
            use_cache=True,
        )
    except LDAPConnectionError as e:
        warn(f"LDAP connection failed for user attribute lookup: {e}")
        return results

    # Build base DN
    base_dn = domain_to_base_dn(domain)

    # Query users in batches using OR filter
    for i in range(0, len(users_needing_query), _LDAP_BATCH_SIZE):
        batch = users_needing_query[i:i + _LDAP_BATCH_SIZE]

        # Build OR filter for batch
        if len(batch) == 1:
            search_filter = f"(&(objectClass=user)(sAMAccountName={batch[0]}))"
        else:
            user_filters = "".join([f"(sAMAccountName={u})" for u in batch])
            search_filter = f"(&(objectClass=user)(|{user_filters}))"

        debug(f"LDAP batch query for {len(batch)} users")

        try:
            search_results = conn.search(
                searchBase=base_dn,
                searchFilter=search_filter,
                attributes=attributes,
                searchControls=None,
            )

            if search_results:
                for entry in search_results:
                    if isinstance(entry, ldapasn1_impacket.SearchResultEntry):
                        entry_attrs: dict[str, Any] = {}
                        sam_name: str | None = None

                        for attribute in entry["attributes"]:
                            attr_name = str(attribute["type"])
                            attr_vals = [str(val) for val in attribute["vals"]]

                            if attr_name.lower() == "samaccountname":
                                sam_name = attr_vals[0].lower() if attr_vals else None
                            elif attr_name.lower() == "pwdlastset":
                                if (ts := _filetime(attr_vals)) is not None:
                                    entry_attrs["pwdLastSet"] = ts
                            elif attr_name.lower() == "lastlogon":
                                if (ts := _filetime(attr_vals)) is not None:
                                    entry_attrs["lastLogon"] = ts
                            elif attr_name.lower() == "objectsid" and attr_vals:
                                try:
                                    binary_sid_data = attribute["vals"][0].asOctets()
                                    sid_str = binary_to_sid(binary_sid_data)
                                    if sid_str:
                                        entry_attrs["sid"] = sid_str
                                except (ValueError, TypeError, AttributeError):
                                    pass

                        if sam_name and entry_attrs:
                            results[sam_name] = entry_attrs
                            if cache:
                                cache_entry = {}
                                for k, v in entry_attrs.items():
                                    if hasattr(v, 'timestamp'):
                                        cache_entry[k] = v.timestamp()
                                    else:
                                        cache_entry[k] = v
                                cache.set("user_attrs", sam_name, cache_entry)
                            debug(f"Got attributes for {sam_name}: pwdLastSet={entry_attrs.get('pwdLastSet')}")

        except Exception as e:
            warn(f"LDAP batch query error: {e}")
            invalidate_ldap_connections("ldap")
            break

    info(f"Retrieved attributes for {len(results)} users via LDAP")
    return results


