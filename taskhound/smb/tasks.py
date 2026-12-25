# Helpers for enumerating and reading scheduled task XMLs over SMB.
#
# This module traverses the C:\Windows\System32\Tasks directory on a
# remote host using Impacket's SMB APIs and returns a list of (path, data)
# pairs containing the task XML bytes. The implementation intentionally
# keeps errors non-fatal: unreadable files are logged and skipped so a
# single permission issue doesn't abort the entire crawl.

import io

from impacket.smbconnection import SMBConnection

from ..utils.logging import warn

TASK_ROOT = r"\Windows\System32\Tasks"

# Prefix variants (with/without leading backslash) for display stripping
_TASK_PREFIX = "Windows\\System32\\Tasks\\"
_TASK_PREFIX_BS = "\\Windows\\System32\\Tasks\\"


def strip_task_root(path: str) -> str:
    """Strip the static ``\\Windows\\System32\\Tasks\\`` prefix for display.

    Handles paths with or without a leading backslash.  Falls back to
    the original string when the prefix is not found.
    """
    if path.startswith(_TASK_PREFIX_BS):
        return path[len(_TASK_PREFIX_BS):]
    if path.startswith(_TASK_PREFIX):
        return path[len(_TASK_PREFIX):]
    return path


def smb_listdir(smb: SMBConnection, share: str, path: str):
    # Return a list of (is_dir, name) entries for `share:path`.
    #
    # Uses Impacket's listPath and normalizes common '.'/'..' entries out.
    items = []
    for f in smb.listPath(share, path + "\\*"):
        name = f.get_longname()
        if name in (".", ".."):
            continue
        items.append((f.is_directory(), name))
    return items


def smb_readfile(smb: SMBConnection, share: str, path: str) -> bytes:
    # Read a file from SMB into memory and return bytes.
    #
    # The caller is expected to handle large files if needed. Scheduled
    # task XMLs are typically small, so an in-memory buffer is fine.
    buff = io.BytesIO()
    smb.getFile(share, path, buff.write)
    return buff.getvalue()


def crawl_tasks(smb: SMBConnection, include_ms: bool = False) -> list[tuple[str, bytes]]:
    # Recursively crawl the scheduled tasks tree and collect XMLs.
    #
    # By default the large \Microsoft subtree is skipped for speed unless
    # `include_ms` is True.
    results: list[tuple[str, bytes]] = []
    share = "C$"

    def recurse(cur: str):
        # The root listing doubles as the access check: if we cannot list it
        # there is nothing to crawl, so propagate the failure to the caller.
        try:
            entries = smb_listdir(smb, share, cur)
        except Exception:
            if cur == TASK_ROOT:
                raise
            # An unreadable subdirectory must not abort the whole crawl.
            warn(f"Failed to list {cur}: continuing with remaining directories")
            return

        for is_dir, name in entries:
            # skip Microsoft subtree for speed unless explicitly asked
            if (not include_ms) and name.lower() == "microsoft" and cur.lower().endswith("windows\\system32\\tasks"):
                continue
            full = cur + "\\" + name
            if is_dir:
                recurse(full)
            else:
                try:
                    data = smb_readfile(smb, share, full)
                    # remove leading backslash for normalized relative path
                    rel = full[1:] if full.startswith("\\") else full
                    results.append((rel, data))
                except Exception as e:
                    # Non-fatal: log and continue
                    warn(f"Failed to read {full}: {e}")

    try:
        recurse(TASK_ROOT)
    except Exception as e:
        raise Exception(f"Failed to access {TASK_ROOT}: {e}") from e
    return results
