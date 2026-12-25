# SMB connection helpers.
#
# Small wrapper around Impacket's SMBConnection to handle cleartext
# passwords, NTLM hashes (LM:NT or NT-only), and optional Kerberos
# authentication. The intent is to keep calling code concise and
# centralize parsing of the different credential formats.
# This is horribly vibe-y but it works. Feel free to PR.

import socket

from impacket.smbconnection import SMBConnection

from ..utils.helpers import is_ipv4


def _parse_hashes(value: str | None, *, is_hash: bool = False):
    # Parse a cleartext password or an NTLM hash string.
    #
    # `is_hash` must be set explicitly by callers that know the value came
    # from a hash source (e.g. `--hashes`). Cleartext passwords may contain
    # `:` (e.g. `P@ss:word`) or be exactly 32 hex characters and must never
    # be sniffed as hashes.
    #
    # Accepts:
    #   - None/empty -> (None, '', '')
    #   - hash 'lm:nt' -> (None, lm, nt)
    #   - hash 'nt' (32-hex or bare) -> (None, '', nt)
    #   - cleartext -> (value, '', '')
    #
    # Returns a tuple suitable for passing into Impacket's login APIs.
    if not value:
        return None, "", ""

    if not is_hash:
        return value, "", ""

    if ":" in value:
        lm, nt = value.split(":", 1)
        return None, lm.strip(), nt.strip()

    return None, "", value.strip()


def smb_connect(
    target: str,
    domain: str,
    username: str,
    password: str | None = None,
    kerberos: bool = False,
    dc_ip: str | None = None,
    timeout: int = 60,
    aes_key: str | None = None,
    hashes: str | None = None,
) -> SMBConnection:
    # Create and authenticate an SMBConnection to `target`.
    #
    # `password` is always treated as cleartext; `hashes` (LM:NT or NT-only)
    # is passed explicitly so cleartext passwords are never sniffed as hashes.
    # For Kerberos mode we delegate to Impacket's kerberosLogin (which supports
    # a KDC host if provided). If an AES key is provided, Kerberos
    # authentication is used automatically.
    # smb_connect is the one-shot form of the two-phase negotiate+login pair below.
    smb = smb_negotiate(target, timeout)
    smb_login(
        smb,
        domain,
        username,
        password=password,
        kerberos=kerberos,
        dc_ip=dc_ip,
        aes_key=aes_key,
        hashes=hashes,
    )
    return smb


def smb_negotiate(target: str, timeout: int = 60) -> SMBConnection:
    """
    Create an SMBConnection and perform negotiation only (no authentication).

    This is useful for LAPS mode where we need to discover the hostname
    before we know which credentials to use.

    Args:
        target: Target IP or hostname
        timeout: Connection timeout in seconds

    Returns:
        SMBConnection after negotiate (not yet authenticated)

    The caller can then:
    1. Call smb.getServerName() to get the hostname
    2. Look up credentials based on hostname
    3. Call smb_login() to authenticate
    """
    return SMBConnection(remoteName=target, remoteHost=target, sess_port=445, timeout=timeout)


def smb_login(
    smb: SMBConnection,
    domain: str,
    username: str,
    password: str | None = None,
    kerberos: bool = False,
    dc_ip: str | None = None,
    aes_key: str | None = None,
    hashes: str | None = None,
) -> None:
    """
    Authenticate an existing SMBConnection.

    This is the second half of a two-phase connection, used for LAPS mode
    where we negotiate first, then authenticate with looked-up credentials.

    Args:
        smb: Existing SMBConnection (after negotiate)
        domain: Domain name (use "." for local accounts like LAPS)
        username: Username to authenticate as
        password: Cleartext password (never sniffed as a hash)
        kerberos: Use Kerberos authentication
        dc_ip: Domain controller IP (for Kerberos)
        aes_key: AES key for Kerberos authentication (128 or 256 bit)
        hashes: NTLM hashes in "LM:NT" or NT-only format (optional)
    """
    if hashes:
        pwd, lmhash, nthash = _parse_hashes(hashes, is_hash=True)
    else:
        pwd, lmhash, nthash = _parse_hashes(password, is_hash=False)

    # AES key implies Kerberos authentication
    if kerberos or aes_key:
        smb.kerberosLogin(
            user=username,
            password=pwd,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            aesKey=aes_key or "",
            TGT=None,
            TGS=None,
            kdcHost=dc_ip,
        )
    else:
        if lmhash or nthash:
            smb.login(username, "", domain, lmhash=lmhash, nthash=nthash)
        else:
            smb.login(username, pwd, domain)


def get_server_sid(
    smb: SMBConnection,
    dc_ip: str | None = None,
    username: str | None = None,
    password: str | None = None,
    hashes: str | None = None,
    kerberos: bool = False,
    hv_loader=None,
) -> str | None:
    """
    Get the server's machine account SID using a multi-tier fallback chain.

    Fallback order:
    1. Cache (fast, persistent)
    2. BloodHound data (if hv_loader provided)
    3. LDAP query (if credentials provided)

    Note: SAMR on the target machine cannot resolve domain computer SIDs because
    the COMPUTER$ account exists in Active Directory, not the local SAM.

    Args:
        smb: Established SMBConnection
        dc_ip: Domain controller IP (for LDAP)
        username: Username for LDAP
        password: Password for LDAP
        hashes: NTLM hashes for LDAP
        kerberos: Use Kerberos for LDAP
        hv_loader: HighValueLoader with BloodHound data (optional)

    Returns:
        SID or None

    Example:
        >>> smb = smb_connect("DC01.corp.local", "CORP", "user", "pass")
        >>> sid = get_server_sid(smb)
        >>> print(sid)
        S-1-5-21-XXXXXXXXX-XXXXXXXX-XXXXXXXX-1002
    """
    try:
        from ..resolver import resolve_name_to_sid

        # Get computer name and domain from SMB
        computer_name = smb.getServerName()
        if not computer_name:
            return None

        # Get FQDN for lookup
        fqdn = smb.getServerDNSHostName()
        if not fqdn:
            server_domain = smb.getServerDNSDomainName()
            if computer_name and server_domain:
                fqdn = f"{computer_name}.{server_domain}"

        domain = smb.getServerDNSDomainName()

        # Use unified name→SID resolution with full fallback chain
        return resolve_name_to_sid(
            name=fqdn or computer_name,
            domain=domain,
            is_computer=True,
            hv_loader=hv_loader,
            dc_ip=dc_ip,
            username=username,
            password=password,
            hashes=hashes,
            kerberos=kerberos,
        )

    except Exception:  # noqa: BLE001 - SID lookup has many failure modes (LDAP, LSA, network)
        return None


def get_server_fqdn(smb: SMBConnection, target_ip: str | None = None, dc_ip: str | None = None, dns_tcp: bool = False) -> str:
    """
    Extract the server's FQDN from an established SMB connection.

    Attempts multiple resolution methods in order:
    1. If target is already an FQDN (has dots, not an IP), use it directly
    2. SMB DNS hostname (most reliable)
    3. Constructed from SMB hostname + DNS domain
    4. DNS PTR lookup using DC as nameserver (if dc_ip provided)
    5. System DNS PTR lookup (fallback)

    Args:
        smb: Established SMBConnection
        target_ip: Original target IP address (used for DNS fallback)
        dc_ip: Domain Controller IP to use as DNS server
        dns_tcp: Force DNS queries over TCP (required for SOCKS proxies)

    Returns:
        FQDN string (e.g., "DC.badsuccessor.lab") or "UNKNOWN_HOST"
    """
    # Method 0: If target already looks like an FQDN (has dots and isn't an IP), use it
    if target_ip and "." in target_ip and not is_ipv4(target_ip):
        return target_ip

    try:
        # Method 1: Try to get the full DNS hostname directly from SMB
        fqdn = smb.getServerDNSHostName()
        if fqdn:
            return fqdn

        # Method 2: Construct from hostname + DNS domain
        server_name = smb.getServerName()
        server_domain = smb.getServerDNSDomainName()

        if server_name and server_domain:
            return f"{server_name}.{server_domain}"
        elif server_name:
            # Have hostname but no domain from SMB, try DNS fallback
            pass
        else:
            # No SMB hostname info at all
            server_name = None
    except (OSError, AttributeError):
        server_name = None

    # Method 3 & 4: DNS fallback - try to resolve via PTR record
    if target_ip and is_ipv4(target_ip):
        # Method 3: Try using DC as DNS server (if provided)
        if dc_ip:
            fqdn = _dns_ptr_lookup(target_ip, nameserver=dc_ip, use_tcp=dns_tcp)
            if fqdn:
                return fqdn

        # Method 4: Try system DNS
        fqdn = _dns_ptr_lookup(target_ip, nameserver=None, use_tcp=dns_tcp)
        if fqdn:
            return fqdn

    # Final fallback: return just the hostname if we have it
    if server_name:
        return server_name

    return "UNKNOWN_HOST"


def _dns_ptr_lookup(ip: str, nameserver: str | None = None, use_tcp: bool = False) -> str | None:
    """
    Perform DNS PTR lookup to resolve IP to hostname.

    Args:
        ip: IP address to resolve
        nameserver: Optional DNS server to query (e.g., DC IP)
        use_tcp: Force DNS queries over TCP (required for SOCKS proxies)

    Returns:
        FQDN if successful, None otherwise
    """
    try:
        # Try using dnspython if available (supports custom nameserver and TCP)
        if nameserver or use_tcp:
            try:
                import dns.exception
                import dns.resolver
                import dns.reversename

                # Create resolver with custom nameserver
                resolver = dns.resolver.Resolver(configure=False)
                if nameserver:
                    resolver.nameservers = [nameserver]
                resolver.timeout = 3
                resolver.lifetime = 3

                # Force TCP if requested (required for SOCKS/proxychains)
                tcp_flag = use_tcp

                # Perform PTR lookup
                rev_name = dns.reversename.from_address(ip)
                answers = resolver.resolve(rev_name, "PTR", tcp=tcp_flag)

                if answers:
                    # Return first answer, strip trailing dot
                    fqdn = str(answers[0]).rstrip(".")
                    return fqdn
            except ImportError:
                # dnspython not available, fall through to socket method
                pass
            except (TimeoutError, OSError, ValueError, dns.exception.DNSException):
                # DNS query failed, fall through to socket method
                pass

        # Fallback: Use system resolver (socket.getfqdn)
        # This uses system DNS settings
        fqdn = socket.getfqdn(ip)

        # Validate we got an actual FQDN, not just the IP back
        if fqdn and fqdn != ip and "." in fqdn:
            return fqdn

        # Also try gethostbyaddr
        hostname, aliaslist, ipaddrlist = socket.gethostbyaddr(ip)
        if hostname and hostname != ip:
            return hostname

    except (OSError, socket.herror, socket.gaierror):
        pass

    return None
