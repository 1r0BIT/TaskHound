"""
BloodHound OpenGraph Upload Module

Handles upload of OpenGraph files to BloodHound CE via API.
"""

import time

from ..opengraph.schema import EXTENSION_SCHEMA
from ..utils.bh_auth import BloodHoundAuthenticator
from ..utils.console import spinner
from ..utils.logging import good, info, status, warn

try:
    import requests

    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# HTTP timeout for all requests (seconds)
TIMEOUT = 30


def normalize_bloodhound_connector(connector: str) -> str:
    """
    Normalize a BloodHound CE connector URI to include scheme and port.

    - localhost -> http://localhost:8080
    - 192.0.2.54 -> http://192.0.2.54:8080
    - http://localhost -> http://localhost:8080
    - https://bh.domain.com -> https://bh.domain.com:443
    - http://localhost:8080 -> http://localhost:8080 (no change)

    Args:
        connector: BloodHound CE connector URI in various formats

    Returns:
        Normalized URI with scheme and port
    """
    from urllib.parse import urlparse

    # Parse the connector URI
    parsed = urlparse(connector)

    # If no scheme, assume http (BHCE default)
    if not parsed.scheme:
        connector = f"http://{connector}"
        parsed = urlparse(connector)

    # Determine default port based on scheme
    default_port = 443 if parsed.scheme == "https" else 8080

    # If port is already specified, use it
    port = parsed.port or default_port

    # Reconstruct URI with explicit port
    netloc = parsed.hostname or parsed.netloc
    normalized = f"{parsed.scheme}://{netloc}:{port}"

    return normalized


def extract_host_from_connector(connector: str) -> str:
    """
    Extract just the hostname/IP from a connector URI.

    Used when only the bare hostname/IP is needed.

    Args:
        connector: Full connector URI (e.g., "http://bh.example.com:8080")

    Returns:
        Just the hostname/IP (e.g., "localhost", "bh.example.com")
    """
    from urllib.parse import urlparse

    parsed = urlparse(connector)

    # If no scheme was provided, the hostname might be in netloc or path
    if parsed.hostname:
        return parsed.hostname
    elif parsed.netloc:
        # Handle case like "192.168.1.1:8080" without scheme
        return parsed.netloc.split(":")[0]
    else:
        # Fallback: assume the whole thing is a hostname
        return connector.split(":")[0]


def _install_schema(authenticator: BloodHoundAuthenticator) -> bool:
    """Install the OpenGraph extension schema (``PUT /api/v2/extensions``, idempotent upsert).

    Declaring the schema is what makes TaskHound's edges traversable in BloodHound v9+
    pathfinding (the ``is_traversable`` flags live in the schema, not the edge payload), and
    must happen *before* the data upload — data ingested before the schema exists stays
    generic until re-uploaded.

    Returns False on pre-v9 servers (the endpoint 404s) or any error, so the caller falls
    back to a generic, Cypher-only upload. ``request()`` returns None on transport/auth
    failure and a real Response (incl. 4xx) otherwise.
    """
    resp = authenticator.request("PUT", "/api/v2/extensions", EXTENSION_SCHEMA)
    if resp is None:
        return False
    if resp.status_code in (200, 201):
        return True
    warn(f"Schema install failed: HTTP {resp.status_code} {resp.text[:200]}")
    return False


def upload_opengraph_batch(
    files: list[str],
    bloodhound_url: str,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    api_key_id: str | None = None,
    timeout: int | None = None,
) -> list[bool]:
    """Upload multiple OpenGraph files with a single auth session.

    Authenticates once, installs the v9 extension schema once (so edges are traversable),
    then uploads each file sequentially. Returns a list of success booleans, one per file.
    """
    bloodhound_url = normalize_bloodhound_connector(bloodhound_url)

    if not HAS_REQUESTS:
        warn("ERROR: 'requests' library not installed")
        return [False] * len(files)

    authenticator = _authenticate_with_fallback(
        bloodhound_url, username, password, api_key, api_key_id, timeout=timeout
    )
    if not authenticator:
        return [False] * len(files)

    # Install the extension schema once, before any upload, so edges ingest as traversable
    if _install_schema(authenticator):
        good("Extension schema installed — TaskHound edges are traversable (BH v9+).")
    else:
        warn("Extension schema not installed (pre-v9?); edges will be generic/Cypher-only.")

    results = []
    for og_file in files:
        status("[*] Starting upload, be patient")
        results.append(_upload_file(authenticator, og_file, "OpenGraph"))

    return results


def _try_with_protocol_fallback(uri: str, try_fn):
    """
    Run ``try_fn(uri)``; on a falsy result retry once on the alternate http<->https URI.

    Shared by BloodHound authentication and the connector connection path so both
    honour the same fallback order and logging.

    Returns the truthy result of the successful attempt, or None if both fail.
    """
    result = try_fn(uri)
    if result:
        return result

    alt_uri = _get_alternate_protocol_uri(uri)
    if not alt_uri:
        return None

    original_scheme = "https" if uri.startswith("https://") else "http"
    alt_scheme = "http" if original_scheme == "https" else "https"
    warn(f"Connection failed with {original_scheme}://, trying {alt_scheme}://...")

    result = try_fn(alt_uri)
    if result:
        status(f"[+] Successfully connected using {alt_scheme}://")
        return result

    return None


def _authenticate_with_fallback(
    bloodhound_url: str,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    api_key_id: str | None = None,
    timeout: int | None = None,
) -> BloodHoundAuthenticator | None:
    """
    Authenticate to BloodHound with automatic protocol fallback.

    If http:// fails, tries https:// and vice versa.

    Args:
        bloodhound_url: Normalized BloodHound URL
        username: BloodHound username
        password: BloodHound password
        api_key: BloodHound API key
        api_key_id: BloodHound API key ID

    Returns:
        Authenticated BloodHoundAuthenticator or None if both protocols fail
    """
    return _try_with_protocol_fallback(
        bloodhound_url,
        lambda url: _try_authenticate(
            url, username, password, api_key, api_key_id, timeout=timeout
        ),
    )


def _try_authenticate(
    url: str,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    api_key_id: str | None = None,
    timeout: int | None = None,
) -> BloodHoundAuthenticator | None:
    """
    Try to authenticate to BloodHound at a specific URL.

    Returns:
        Authenticated BloodHoundAuthenticator or None if authentication fails
    """
    try:
        authenticator = BloodHoundAuthenticator(
            base_url=url,
            username=username,
            password=password,
            api_key=api_key,
            api_key_id=api_key_id,
            timeout=timeout if timeout is not None else TIMEOUT,
        )

        # Test authentication
        if api_key and api_key_id:
            info(f"Using API key authentication for BloodHound at {url}")
            resp = authenticator.request("GET", "/api/version")
            if resp is None or resp.status_code != 200:
                return None
        else:
            if not authenticator.get_token():
                return None
            good(f"Authenticated to BloodHound at {url}")

        return authenticator

    except Exception as e:
        warn(f"Unexpected authentication error: {e}")
        return None


def _get_alternate_protocol_uri(uri: str) -> str | None:
    """
    Get the alternate protocol URI (http <-> https).

    Only swaps the protocol, keeps the same port.

    Args:
        uri: Original URI (e.g., "http://localhost:8080")

    Returns:
        URI with alternate protocol, or None if not applicable
    """
    from urllib.parse import urlparse, urlunparse

    parsed = urlparse(uri)

    if parsed.scheme == "http":
        # http -> https (keep same port)
        new_netloc = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        return urlunparse(("https", new_netloc, parsed.path, "", "", ""))
    elif parsed.scheme == "https":
        # https -> http (keep same port)
        new_netloc = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        return urlunparse(("http", new_netloc, parsed.path, "", "", ""))

    return None


def _find_upload_job(authenticator: BloodHoundAuthenticator, job_id: int) -> dict | None:
    """Locate an upload job by id, paginating the list and falling back to a direct lookup."""
    limit = 100
    skip = 0
    seen_ids: set = set()

    while True:
        response = authenticator.request("GET", f"/api/v2/file-upload?skip={skip}&limit={limit}")
        if response is None:
            return None
        response.raise_for_status()
        jobs = response.json().get("data", []) or []

        for job in jobs:
            if job.get("id") == job_id:
                return job

        if len(jobs) < limit:
            break

        page_ids = {job.get("id") for job in jobs if job.get("id") is not None}
        if not page_ids or page_ids <= seen_ids:
            # Server ignores `skip` (or returns id-less rows); stop instead of looping.
            break
        seen_ids.update(page_ids)
        skip += limit

    # Fallback for servers that do not paginate the job list.
    response = authenticator.request("GET", f"/api/v2/file-upload/{job_id}")
    if response is not None and response.status_code == 200:
        data = response.json().get("data")
        if isinstance(data, list):
            for job in data:
                if isinstance(job, dict) and job.get("id") == job_id:
                    return job
        elif isinstance(data, dict) and data.get("id") == job_id:
            return data
    return None


def _wait_for_job_completion(
    authenticator: BloodHoundAuthenticator,
    job_id: int,
    max_wait_time: int = 300,  # 5 minutes
    initial_delay: float = 1.0,
    max_delay: float = 10.0,
) -> bool:
    """
    Poll BloodHound for job completion with exponential backoff.

    Uses a monotonic deadline so ``max_wait_time`` is honored regardless of how
    many polls fit in the window.

    Args:
        authenticator: Authenticated BloodHound connection helper
        job_id: Upload job ID to check
        max_wait_time: Maximum time to wait for job completion (seconds)
        initial_delay: Initial delay between polls (will increase exponentially)
        max_delay: Maximum delay between polls (seconds)

    Returns:
        True if job completed successfully, False otherwise
    """
    status_map = {
        0: "running",
        1: "completed",
        2: "completed",  # success/completed
        3: "failed",
        4: "canceled",
        5: "failed",  # timeout/all files failed
        6: "ingesting",  # Still processing
        7: "analyzing",  # Still processing
    }

    deadline = time.monotonic() + max_wait_time
    retry_delay = initial_delay
    attempt = 0

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break

        time.sleep(min(retry_delay, remaining))
        attempt += 1

        try:
            job = _find_upload_job(authenticator, job_id)
            if job is None:
                info(f"Job {job_id} not found in upload job list (attempt {attempt})")
            else:
                job_status = job.get("status", "")

                # BloodHound API returns integer status codes, not strings
                if isinstance(job_status, int):
                    status_name = status_map.get(job_status, f"unknown_{job_status}")
                else:
                    status_name = str(job_status).lower() if job_status else "unknown"

                if status_name in ["completed", "success"] or job_status == 2:
                    failed = job.get("failed_files_count", job.get("failed_files", 0))
                    if failed == 0:
                        status(f"[+] Data uploaded (Job {job_id})")
                        return True
                    warn(f"Job {job_id} completed with {failed} failed files")
                    if "errors" in job:
                        for error in job["errors"][:3]:  # Show first 3 errors
                            warn(f"  Error: {error}")
                    return False

                elif status_name in ["failed", "error"] or job_status in [3, 4, 5]:
                    # Status 3 = failed, 4 = canceled, 5 = timeout/all files failed
                    error_msg = job.get("status_message", job.get("error", "Unknown error"))
                    warn(f"Job {job_id} failed: {error_msg}")
                    return False

                elif status_name in ["running", "ingesting", "analyzing"] or job_status in [0, 6, 7]:
                    info(f"Job {job_id} status: {status_name} (attempt {attempt})")
                else:
                    # Unknown status - log but don't fail immediately
                    info(f"Job {job_id} status: {job_status} ({status_name}) (attempt {attempt})")

        except requests.Timeout:
            warn(f"Timeout checking job status (attempt {attempt})")
        except requests.RequestException as e:
            warn(f"Error checking job status (attempt {attempt}): {e}")

        retry_delay = min(retry_delay * 1.5, max_delay)

    warn(f"Timeout waiting for job {job_id} after {max_wait_time}s ({attempt} attempts)")
    return False


def _upload_file(
    authenticator: BloodHoundAuthenticator,
    file_path: str,
    file_type: str,
) -> bool:
    """
    Upload a single file to BloodHound with proper error handling and job polling.

    Args:
        authenticator: Authenticated BloodHound connection helper
        file_path: Path to file to upload
        file_type: Description of file type for logging

    Returns:
        True if upload and processing succeeded, False otherwise
    """
    try:
        # Start upload job
        job_response = authenticator.request("POST", "/api/v2/file-upload/start", {})
        if job_response is None:
            warn("Failed to start upload job")
            return False

        job_response.raise_for_status()
        job_id = job_response.json()["data"]["id"]
        info(f"Started upload job {job_id}")

        # Upload file
        with open(file_path) as f:
            file_data = f.read()

        # Use spinner for the upload and processing (indeterminate duration)
        with spinner(f"Uploading {file_type} data ({len(file_data)} bytes)"):
            # For file upload, we need to be careful with Content-Type if using Bearer token
            # The authenticator handles JSON body encoding, but here we are sending raw bytes (JSON string)
            # The API expects application/json

            upload_response = authenticator.request(
                "POST",
                f"/api/v2/file-upload/{job_id}",
                body=file_data.encode(),
                headers={"Content-Type": "application/json"}
            )

            if upload_response is None:
                warn("Failed to upload file content")
                return False

            upload_response.raise_for_status()

            # End job
            end_response = authenticator.request("POST", f"/api/v2/file-upload/{job_id}/end")
            if end_response is None:
                warn("Failed to end upload job")
                return False

            end_response.raise_for_status()

            # Wait for processing with exponential backoff
            return _wait_for_job_completion(authenticator, job_id)

    except requests.Timeout:
        request_timeout = getattr(authenticator, "timeout", TIMEOUT)
        warn(f"Timeout uploading {file_type} file (request took longer than {request_timeout}s)")
        return False
    except requests.RequestException as e:
        warn(f"Network error uploading {file_type} file: {e}")
        return False
    except FileNotFoundError:
        warn(f"File not found: {file_path}")
        return False
    except Exception as e:
        warn(f"Unexpected error uploading {file_type} file: {e}")
        return False
