# Offline processing for previously collected task XML files.
#
# This module handles processing of XML files from a directory structure
# created by the --backup option, allowing offline analysis without
# network access to the target hosts.

import os
import traceback
from typing import Any

from ..classification import classify_task
from ..models.task import TaskRow
from ..output.printer import format_block
from ..parsers.highvalue import HighValueLoader
from ..parsers.task_xml import parse_task_xml
from ..utils.logging import good, info, warn
from .helpers import sort_tasks_by_priority


def _looks_like_task_xml(file_path: str) -> bool:
    """Return True when the file header looks like a Windows scheduled task XML."""
    try:
        with open(file_path, "rb") as f:
            header = f.read(200)
    except OSError:
        return False

    if b"<?xml" in header or b"<Task" in header:
        return True
    if header.startswith(b"\xff\xfe") and (
        b"<\x00T\x00a\x00s\x00k" in header or b"<\x00?\x00x\x00m\x00l" in header
    ):
        return True
    return b"<\x00T\x00a\x00s\x00k" in header or b"\x00<\x00T\x00a\x00s\x00k" in header


def _has_direct_task_xml(directory: str) -> bool:
    """Return True when a directory directly contains a task XML file."""
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.is_file() and not entry.name.startswith(".") and _looks_like_task_xml(entry.path):
                    return True
    except OSError:
        return False
    return False


def _find_task_root(host_dir: str) -> str | None:
    """Locate the scheduled-task directory inside a host directory, if any."""
    candidates = [
        os.path.join(host_dir, "tasks", "Windows", "System32", "Tasks"),
        os.path.join(host_dir, "Windows", "System32", "Tasks"),
        os.path.join(host_dir, "tasks"),
    ]
    for candidate in candidates:
        if os.path.isdir(candidate):
            return candidate
    return None


def _collect_task_files(host_dir: str) -> list[tuple[str, str]]:
    """Collect (relative_path, file_path) pairs for task files only."""
    task_root = _find_task_root(host_dir)
    if task_root is not None:
        files: list[tuple[str, str]] = []
        for root, dirs, names in os.walk(task_root):
            dirs[:] = sorted(d for d in dirs if not d.startswith("."))
            for name in sorted(names):
                if name.startswith("."):
                    continue
                file_path = os.path.join(root, name)
                if not _looks_like_task_xml(file_path):
                    continue
                rel_path = os.path.relpath(file_path, host_dir).replace(os.sep, "\\")
                files.append((rel_path, file_path))
        return files

    # Flat host XML directory: only direct task XML files, never subdirectories
    # such as masterkeys/ or credentials/.
    files = []
    try:
        with os.scandir(host_dir) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                if not entry.is_file() or entry.name.startswith("."):
                    continue
                if not _looks_like_task_xml(entry.path):
                    continue
                files.append((entry.name, entry.path))
    except OSError:
        return []
    return files


def process_offline_directory(
    offline_dir: str,
    hv: HighValueLoader | None,
    show_unsaved_creds: bool,
    include_local: bool,
    all_rows: list[TaskRow],
    debug: bool,
    no_ldap: bool = False,
    dpapi_key: str | None = None,
    concise: bool = False,
    match_bare_runas: bool = False,
    hostname: str | None = None,
) -> list[str]:
    """
    Process previously collected XML files from a directory structure.

    Expected directory structure:
        offline_dir/
        ├── hostname1/
        │   └── Windows/System32/Tasks/...
        └── hostname2/
            └── Windows/System32/Tasks/...

    Args:
        offline_dir: Path to the offline directory containing host subdirectories
        hv: HighValueLoader for privilege detection
        show_unsaved_creds: Show tasks without saved credentials
        include_local: Include local system account tasks
        all_rows: List to append result rows to
        debug: Enable debug output
        no_ldap: Disable LDAP SID resolution
        dpapi_key: DPAPI key for decryption
        concise: Use concise output format

    Returns:
        List of printable output strings
    """
    out_lines: list[str] = []

    offline_dir = os.path.normpath(offline_dir)
    if not os.path.exists(offline_dir) or not os.path.isdir(offline_dir):
        warn(f"Offline directory does not exist or is not a directory: {offline_dir}")
        return out_lines

    # Check if offline_dir itself is a single-host structure:
    # - dpapi_loot (masterkeys/credentials directly, or a dpapi_loot/ subdirectory)
    # - live --backup layout (<host>/tasks/[...])
    # - disk extraction layout (<host>/Windows/System32/Tasks)
    # - flat directory of task XML files
    has_masterkeys = os.path.isdir(os.path.join(offline_dir, "masterkeys"))
    has_credentials = os.path.isdir(os.path.join(offline_dir, "credentials"))
    has_tasks_dir = os.path.isdir(os.path.join(offline_dir, "Windows", "System32", "Tasks"))
    has_tasks_subdir = os.path.isdir(os.path.join(offline_dir, "tasks"))
    has_dpapi_loot = os.path.isdir(os.path.join(offline_dir, "dpapi_loot"))
    has_flat_task_xml = _has_direct_task_xml(offline_dir)

    # If this looks like a single-host structure, process it directly
    # This handles both: with DPAPI key (decrypt creds) and without (just process tasks)
    if (
        has_masterkeys
        or has_credentials
        or has_tasks_dir
        or has_tasks_subdir
        or has_dpapi_loot
        or has_flat_task_xml
    ):
        hostname = hostname or os.path.basename(os.path.abspath(offline_dir)) or "UNKNOWN"
        info(f"Detected single-host backup structure for {hostname}")

        decrypted_creds: list[Any] = []
        if dpapi_key and ((has_masterkeys and has_credentials) or has_dpapi_loot):
            dpapi_lines, decrypted_creds = _process_offline_dpapi_decryption(hostname, offline_dir, dpapi_key, debug)
            out_lines.extend(dpapi_lines)

        # Also process any XML files in this directory, passing decrypted creds for matching
        lines = _process_offline_host(
            hostname, offline_dir, hv, show_unsaved_creds, include_local, all_rows, debug, no_ldap, concise,
            decrypted_creds=decrypted_creds, match_bare_runas=match_bare_runas,
        )
        out_lines.extend(lines)
        return out_lines

    # Look for host directories (subdirectories of offline_dir)
    try:
        host_dirs = [
            d for d in os.listdir(offline_dir) if os.path.isdir(os.path.join(offline_dir, d)) and not d.startswith(".")
        ]
    except Exception as e:
        warn(f"Failed to list offline directory {offline_dir}: {e}")
        return out_lines

    if not host_dirs:
        warn(f"No host directories found in offline directory: {offline_dir}")
        return out_lines

    total_hosts = len(host_dirs)
    good(f"Offline mode: Found {total_hosts} host directories to process")

    # Decrypt DPAPI files and collect credentials per host
    host_decrypted_creds: dict[str, list] = {}  # hostname -> decrypted_creds
    if dpapi_key:
        info("DPAPI key provided - will decrypt collected credential files")
        for host in host_dirs:
            host_path = os.path.join(offline_dir, host)
            dpapi_lines, decrypted_creds = _process_offline_dpapi_decryption(host, host_path, dpapi_key, debug)
            out_lines.extend(dpapi_lines)
            if decrypted_creds:
                host_decrypted_creds[host] = decrypted_creds

    # Process task XML files, passing decrypted creds for matching
    for host_dir in host_dirs:
        host_path = os.path.join(offline_dir, host_dir)
        lines = _process_offline_host(
            host_dir, host_path, hv, show_unsaved_creds, include_local, all_rows, debug, no_ldap, concise,
            decrypted_creds=host_decrypted_creds.get(host_dir, []), match_bare_runas=match_bare_runas,
        )
        out_lines.extend(lines)

    return out_lines


def _process_offline_dpapi_decryption(hostname: str, host_dir: str, dpapi_key: str, debug: bool) -> tuple[list[str], list]:
    """
    Process DPAPI files from offline collection.

    Checks multiple directory structures for DPAPI loot:
    1. Direct dpapi_loot structure (host_dir/masterkeys/)
    2. Combined --backup --loot structure (host_dir/dpapi_loot/)
    3. Legacy structure (host_dir/dpapi_loot/hostname/)

    Args:
        hostname: The hostname being processed
        host_dir: Path to the host's directory
        dpapi_key: DPAPI SYSTEM userkey for decryption
        debug: Enable debug output

    Returns:
        Tuple of (out_lines, decrypted_creds) where:
        - out_lines: List of printable output strings
        - decrypted_creds: List of ScheduledTaskCredential objects for task matching
    """
    out_lines: list[str] = []
    decrypted_creds: list = []

    # Check if this directory has dpapi_loot structure
    # Priority order:
    # 1. Check if current directory has masterkeys/ (direct dpapi_loot structure)
    # 2. Check for dpapi_loot/ subdirectory (--backup --loot combined structure)
    # 3. Check for dpapi_loot/hostname subdirectory (legacy structure)

    dpapi_loot_dir = None

    if os.path.exists(os.path.join(host_dir, "masterkeys")):
        # Direct dpapi_loot structure
        dpapi_loot_dir = host_dir
    elif os.path.exists(os.path.join(host_dir, "dpapi_loot", "masterkeys")):
        # Combined --backup --loot structure: backup_dir/hostname/dpapi_loot/
        dpapi_loot_dir = os.path.join(host_dir, "dpapi_loot")
    elif os.path.exists(os.path.join(host_dir, "dpapi_loot", hostname, "masterkeys")):
        # Legacy structure: dpapi_loot/hostname/
        dpapi_loot_dir = os.path.join(host_dir, "dpapi_loot", hostname)

    if not dpapi_loot_dir:
        # No DPAPI files found for this host
        return out_lines, decrypted_creds

    try:
        from ..dpapi.looter import decrypt_offline_dpapi_files

        info(f"{hostname}: Decrypting DPAPI files from offline collection...")
        decrypted_creds = decrypt_offline_dpapi_files(dpapi_loot_dir, dpapi_key)
        decrypted_count = sum(1 for c in decrypted_creds if getattr(c, "password", None) is not None)
        protected_count = sum(1 for c in decrypted_creds if getattr(c, "credential_guard", False) is True)

        if decrypted_count:
            good(f"{hostname}: Successfully decrypted {decrypted_count} Task Scheduler credentials!")
        if protected_count:
            warn(
                f"{hostname}: {protected_count} Task Scheduler credential(s) are protected by Credential Guard "
                "and cannot be decrypted offline"
            )

        if decrypted_creds:
            out_lines.append("")
            out_lines.append(f"{'=' * 80}")
            out_lines.append(f"CREDENTIALS FROM OFFLINE DPAPI FILES - {hostname}")
            out_lines.append(f"{'=' * 80}")
            out_lines.append("")
            out_lines.append("NOTE: Task GUIDs from credential TargetName field:")
            out_lines.append("      Domain:batch=TaskScheduler:Task:{GUID}")
            out_lines.append("      If task is deleted, credential blob persists (orphaned credential)")
            out_lines.append("")

            for cred in decrypted_creds:
                out_lines.append("")
                out_lines.append(f"Task Name    : {cred.task_name or '(Unknown - see Task GUID)'}")
                out_lines.append(f"Task GUID    : {cred.target}")
                out_lines.append(f"Username     : {cred.username}")
                if getattr(cred, "credential_guard", False) is True:
                    out_lines.append("Password     : [Credential Guard-protected - unavailable offline]")
                else:
                    out_lines.append(f"Password     : {cred.password}")
                out_lines.append(f"Blob File    : {cred.blob_path}")
                out_lines.append(f"{'-' * 80}")

            out_lines.append(f"{'=' * 80}")
            out_lines.append("")
        elif not protected_count:
            info(f"{hostname}: No credentials decrypted from offline files")

    except Exception as e:
        warn(f"{hostname}: Failed to decrypt offline DPAPI files: {e}")
        if debug:
            traceback.print_exc()

    return out_lines, decrypted_creds


def _process_offline_host(
    hostname: str,
    host_dir: str,
    hv: HighValueLoader | None,
    show_unsaved_creds: bool,
    include_local: bool,
    all_rows: list[TaskRow],
    debug: bool,
    no_ldap: bool = False,
    concise: bool = False,
    decrypted_creds: list | None = None,
    match_bare_runas: bool = False,
) -> list[str]:
    """
    Process XML files for a single host from offline directory.

    Args:
        hostname: The hostname being processed
        host_dir: Path to the host's directory
        hv: HighValueLoader for privilege detection
        show_unsaved_creds: Show tasks without saved credentials
        include_local: Include local system account tasks
        all_rows: List to append result rows to
        debug: Enable debug output
        no_ldap: Disable LDAP SID resolution
        concise: Use concise output format
        decrypted_creds: List of decrypted credentials to match with tasks

    Returns:
        List of printable output strings
    """
    # Import the credential matching function from online module
    from .online import _match_decrypted_password

    out_lines: list[str] = []
    xml_files = _collect_task_files(host_dir)

    if not xml_files:
        warn(f"{hostname}: No XML files found in offline directory")
        return out_lines

    good(f"{hostname}: Processing {len(xml_files)} XML files from offline directory")

    priv_count = 0
    priv_lines: list[str] = []
    task_lines: list[str] = []

    for rel_path, file_path in xml_files:
        try:
            with open(file_path, "rb") as f:
                xml_bytes = f.read()
        except Exception as e:
            if debug:
                warn(f"{hostname}: Failed to read {file_path}: {e}")
            continue

        meta = parse_task_xml(xml_bytes)
        runas = meta.get("runas")
        if not runas:
            # If we can't determine who the task runs as, skip it for now
            continue

        what = meta.get("command") or ""
        if meta.get("arguments"):
            what = f"{what} {meta.get('arguments')}"

        # For offline processing, target_ip is not applicable (already offline)
        row = TaskRow.from_meta(hostname, rel_path, meta, target_ip=None)

        # Use shared classification logic
        # Note: pwd_cache is None for offline mode since we can't query LDAP
        result = classify_task(
            row=row,
            meta=meta,
            runas=runas,
            rel_path=rel_path,
            hv=hv,
            show_unsaved_creds=show_unsaved_creds,
            include_local=include_local,
            pwd_cache=None,  # No LDAP in offline mode
            match_bare_runas=match_bare_runas,
        )

        if not result.should_include:
            continue

        # Update row with classification results (like online mode does)
        row.type = result.task_type
        row.reason = result.reason
        row.password_analysis = result.password_analysis

        # Match decrypted credentials to this task (if we have any)
        if decrypted_creds and runas:
            matched_password = _match_decrypted_password(runas, decrypted_creds, row.resolved_runas)
            if matched_password:
                row.decrypted_password = matched_password

        # Get cache for gMSA detection
        from ..utils.cache_manager import get_cache
        cache = get_cache()

        # Format output block based on classification
        if result.task_type in ("TIER-0", "PRIV"):
            priv_lines.extend(
                format_block(
                    result.task_type,
                    rel_path,
                    runas,
                    what,
                    meta.get("author") or "",
                    meta.get("date") or "",
                    extra_reason=result.reason,
                    password_analysis=result.password_analysis,
                    hv=hv,
                    no_ldap=no_ldap,
                    dc_ip=None,
                    hostname=hostname,
                    enabled=meta.get("enabled"),
                    ldap_domain=None,
                    ldap_user=None,
                    ldap_password=None,
                    meta=meta,
                    decrypted_creds=decrypted_creds,
                    concise=concise,
                    cache_manager=cache,
                )
            )
            priv_count += 1
        else:
            # Regular TASK
            task_lines.extend(
                format_block(
                    "TASK",
                    rel_path,
                    runas,
                    what,
                    meta.get("author") or "",
                    meta.get("date") or "",
                    password_analysis=result.password_analysis,
                    hv=hv,
                    no_ldap=no_ldap,
                    dc_ip=None,
                    hostname=hostname,
                    enabled=meta.get("enabled"),
                    ldap_domain=None,
                    ldap_user=None,
                    ldap_password=None,
                    meta=meta,
                    decrypted_creds=decrypted_creds,
                    concise=concise,
                    cache_manager=cache,
                )
            )

        all_rows.append(row)

    lines = priv_lines + task_lines
    # Sort tasks by priority: TIER-0 > PRIV > TASK
    sorted_lines = sort_tasks_by_priority(lines)
    total = len(xml_files)
    good(f"{hostname}: Found {total} tasks, privileged {priv_count if (hv and hv.loaded) else 'N/A'}")
    return sorted_lines
