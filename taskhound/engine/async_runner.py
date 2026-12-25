# Async/parallel processing for multi-target scanning.
#
# This module provides ThreadPoolExecutor-based parallel processing for
# scanning multiple hosts. Uses threading (not asyncio) because SMB/RPC
# operations are blocking I/O.
#
# Thread-safety considerations:
# - CacheManager.session uses RLock for thread-safe dict access
# - SQLite WAL mode handles concurrent writes
# - Rich console handles thread-safe output
# - LAPS cache is read-only during parallel phase (pre-populated in CLI)
# - SID resolution is dynamic with benign race conditions (same value written)

import random
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from ..laps import LAPSFailure
from ..models.service import ServiceRow
from ..models.task import TaskRow
from ..utils.console import (
    console,
    info,
    print_scan_complete,
    status,
    warn,
)


@dataclass
class AsyncConfig:
    """Configuration for async/parallel processing."""

    workers: int = 10
    """Number of concurrent worker threads."""

    rate_limit: float | None = None
    """Maximum targets per second. None = unlimited."""

    jitter: float | None = None
    """Random delay (0 to N seconds) between hosts. Only for sequential mode."""


@dataclass
class TargetResult:
    """Result from processing a single target."""

    target: str
    """Target IP or hostname."""

    success: bool
    """Whether processing succeeded."""

    skipped: bool = False
    """Whether target was skipped (e.g., dual-homed duplicate)."""

    lines: list[str] = field(default_factory=list)
    """Output lines from processing."""

    rows: list[TaskRow] = field(default_factory=list)
    """Structured task data rows for export."""

    service_rows: list[ServiceRow] = field(default_factory=list)
    """Structured service data rows for export."""

    laps_result: bool | LAPSFailure | None = None
    """LAPS authentication result if applicable."""

    error: str | None = None
    """Error message if processing failed."""

    elapsed_ms: float = 0.0
    """Processing time in milliseconds."""


class _RateGate:
    """Monotonic next-start scheduling gate shared by all workers.

    Each caller reserves a start slot spaced at least ``1 / rate_limit``
    seconds after the previous one. Slots are reserved under a lock so
    concurrent workers cannot burst, and waiting happens outside the lock.
    The first caller starts immediately.
    """

    def __init__(self, rate_limit: float):
        self._interval = 1.0 / rate_limit
        self._lock = threading.Lock()
        self._next_start: float | None = None

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            if self._next_start is None or now >= self._next_start:
                self._next_start = now + self._interval
                return
            start_at = self._next_start
            self._next_start += self._interval

        delay = start_at - time.monotonic()
        if delay > 0:
            time.sleep(delay)


class AsyncTaskHound:
    """
    Parallel task scanner using ThreadPoolExecutor.

    Usage:
        async_engine = AsyncTaskHound(config=AsyncConfig(workers=20))
        results = async_engine.run(targets, process_fn, **kwargs)

    The process_fn should have the signature:
        def process_fn(target: str, all_rows: List[Dict], **kwargs) -> Tuple[List[str], Optional[LAPSResult]]
    """

    def __init__(self, config: AsyncConfig | None = None):
        """
        Initialize async engine.

        Args:
            config: Async configuration. Uses defaults if not provided.
        """
        self.config = config or AsyncConfig()
        self._output_lock = threading.Lock()

        # Statistics
        self._succeeded = 0
        self._failed = 0
        self._skipped = 0
        self._lock = threading.Lock()

        # Rich progress bar
        self._progress: Progress | None = None
        self._task_id: TaskID | None = None

    def _make_rate_gate(self) -> _RateGate | None:
        """Create a per-run scheduling gate when rate limiting is configured."""
        rate_limit = self.config.rate_limit
        if rate_limit is None or rate_limit <= 0:
            return None
        return _RateGate(rate_limit)

    @staticmethod
    def _make_progress() -> Progress:
        """Create the Rich progress bar used by parallel and sequential scans."""
        return Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]Scanning[/]"),
            BarColumn(bar_width=40),
            TaskProgressColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            TextColumn("│"),
            TimeRemainingColumn(),
            TextColumn("[dim]{task.fields[status]}[/]"),
            console=console,
            transient=False,
        )

    def _execute_target(
        self,
        target: str,
        process_fn: Callable,
        kwargs: dict[str, Any],
    ) -> TargetResult:
        """Run process_fn for one target and normalize the outcome.

        Shared by parallel workers and sequential mode. Collects per-target
        rows/service rows, classifies failure and skip rows, handles exceptions
        and cleans up the thread-local cache connection.
        """
        start_time = time.perf_counter()
        result = TargetResult(target=target, success=False)

        # Each target gets its own row collectors
        target_rows: list[TaskRow] = []
        target_service_rows: list[ServiceRow] = []

        try:
            # Override the shared service_rows list with a per-target one
            worker_kwargs = dict(kwargs)
            worker_kwargs["all_service_rows"] = target_service_rows

            # Call the actual processing function
            lines, laps_result = process_fn(
                target=target,
                all_rows=target_rows,
                **worker_kwargs
            )

            # process_target adds FAILURE rows on connection errors and
            # SKIPPED rows for dual-homed duplicates.
            has_failure = any(
                row.type == "FAILURE"
                for row in target_rows
            )
            has_skipped = any(
                row.type == "SKIPPED"
                for row in target_rows
            )

            result.success = not has_failure and not has_skipped
            result.lines = lines
            result.rows = target_rows
            result.service_rows = target_service_rows
            result.laps_result = laps_result

            # Mark as skipped only if explicitly flagged via SKIPPED row
            # (not just because results are empty after filtering)
            if has_skipped:
                result.skipped = True

            if has_failure:
                # Extract error reason from failure row
                for row in target_rows:
                    if row.type == "FAILURE":
                        result.error = row.reason or "Unknown failure"
                        break

        except Exception as e:
            result.error = str(e)
            result.rows = target_rows  # May have partial data

            # Log error with output lock
            with self._output_lock:
                warn(f"{target}: Processing failed: {e}")

        finally:
            # Clean up thread-local cache connection to avoid ResourceWarning
            from ..utils.cache_manager import get_cache
            cache = get_cache()
            if cache:
                cache.close_thread_connection()

        result.elapsed_ms = (time.perf_counter() - start_time) * 1000
        return result

    def _record_result(
        self,
        result: TargetResult,
        progress: Progress | None,
        task_id: TaskID | None,
    ) -> None:
        """Update scan counters and the Rich progress bar for a finished target."""
        with self._lock:
            if result.skipped:
                self._skipped += 1
            elif result.success:
                self._succeeded += 1
            else:
                self._failed += 1

        if progress is None or task_id is None:
            return

        if result.skipped:
            status_text = f"[yellow][~][/] {result.target} [dim](skipped)[/]"
        elif result.success:
            task_count = len([r for r in result.rows if r.type not in ("FAILURE", None)])
            status_text = f"[green][+][/] {result.target} ({task_count} tasks)"
        else:
            error_short = (result.error or "Error")[:30]
            status_text = f"[red][-][/] {result.target}: {error_short}"

        progress.update(task_id, advance=1, status=status_text)

    def _report_scan(
        self,
        results: list[TargetResult],
        target_count: int,
        start_time: float,
    ) -> None:
        """Print scan completion statistics."""
        total_time = time.perf_counter() - start_time
        avg_time = (total_time / target_count) * 1000 if target_count else 0
        _print_scan_stats(results, self._succeeded, self._failed, total_time, avg_time, self._skipped)

    def _process_single(
        self,
        target: str,
        process_fn: Callable,
        kwargs: dict[str, Any],
        rate_gate: _RateGate | None = None,
    ) -> TargetResult:
        """
        Process a single target in a worker thread.

        Args:
            target: Target to process
            process_fn: Function to call for processing
            kwargs: Keyword arguments to pass to process_fn
            rate_gate: Shared rate scheduling gate (None = unlimited)

        Returns:
            TargetResult with processing outcome
        """
        # Wait for the next scheduled start slot
        if rate_gate is not None:
            rate_gate.wait()

        result = self._execute_target(target, process_fn, kwargs)
        self._record_result(result, self._progress, self._task_id)
        return result

    def run(
        self,
        targets: list[str],
        process_fn: Callable,
        **kwargs,
    ) -> list[TargetResult]:
        """
        Process multiple targets in parallel.

        Args:
            targets: List of target IPs or hostnames
            process_fn: Function to process each target. Should have signature:
                        process_fn(target, all_rows, **kwargs) -> (lines, laps_result)
            **kwargs: Additional arguments passed to process_fn

        Returns:
            List of TargetResult objects in completion order
        """
        if not targets:
            return []

        # Handle single-threaded mode (--threads 1)
        if self.config.workers == 1:
            return self._run_sequential(targets, process_fn, kwargs)

        self._succeeded = 0
        self._failed = 0
        self._skipped = 0
        results: list[TargetResult] = []
        start_time = time.perf_counter()

        status(f"[*] Starting parallel scan: {len(targets)} targets, {self.config.workers} workers")
        if self.config.rate_limit:
            info(f"Rate limit: {self.config.rate_limit} targets/second")

        rate_gate = self._make_rate_gate()

        # Create Rich progress bar
        progress = self._make_progress()

        try:
            with progress:
                self._progress = progress
                self._task_id = progress.add_task(
                    "Scanning", total=len(targets), status=""
                )

                with ThreadPoolExecutor(max_workers=self.config.workers) as executor:
                    # Submit all tasks
                    futures = {
                        executor.submit(
                            self._process_single, target, process_fn, kwargs, rate_gate
                        ): target
                        for target in targets
                    }

                    # Collect results as they complete
                    for future in as_completed(futures):
                        target = futures[future]
                        try:
                            result = future.result()
                            results.append(result)
                        except Exception as e:
                            # Should not happen since _process_single catches exceptions
                            results.append(TargetResult(
                                target=target,
                                success=False,
                                error=f"Unexpected error: {e}"
                            ))
        finally:
            self._progress = None
            self._task_id = None

        # Print completion summary with scan statistics
        self._report_scan(results, len(targets), start_time)

        return results

    def _run_sequential(
        self,
        targets: list[str],
        process_fn: Callable,
        kwargs: dict[str, Any],
    ) -> list[TargetResult]:
        """
        Run targets sequentially (--threads 1 mode).

        Behaves identically to the original non-async engine but with Rich progress.
        """
        self._succeeded = 0
        self._failed = 0
        self._skipped = 0
        results: list[TargetResult] = []
        start_time = time.perf_counter()

        jitter_msg = f" (jitter: 0-{self.config.jitter}s)" if self.config.jitter else ""
        rate_msg = f" (rate limit: {self.config.rate_limit}/s)" if self.config.rate_limit and self.config.rate_limit > 0 else ""
        info(f"Sequential scan: {len(targets)} targets{jitter_msg}{rate_msg}")
        rate_gate = self._make_rate_gate()

        # Create Rich progress bar for sequential mode too
        progress = self._make_progress()

        with progress:
            task_id = progress.add_task("Scanning", total=len(targets), status="")

            for index, target in enumerate(targets):
                # Apply jitter delay before scanning (skip first target)
                if self.config.jitter and index > 0:
                    jitter_delay = random.uniform(0, self.config.jitter)
                    progress.update(task_id, status=f"[dim]Waiting {jitter_delay:.1f}s...[/]")
                    time.sleep(jitter_delay)

                # Reserve the next rate-limit start slot (after jitter so gaps hold)
                if rate_gate is not None:
                    rate_gate.wait()

                result = self._execute_target(target, process_fn, kwargs)
                results.append(result)
                self._record_result(result, progress, task_id)

        # Print completion summary with scan statistics
        self._report_scan(results, len(targets), start_time)

        return results


def aggregate_results(results: list[TargetResult]) -> tuple[list[TaskRow], list[ServiceRow], list[LAPSFailure], int]:
    """
    Aggregate results from parallel processing.

    Args:
        results: List of TargetResult objects

    Returns:
        Tuple of (all_rows, all_service_rows, laps_failures, laps_successes)
    """
    all_rows: list[TaskRow] = []
    all_service_rows: list[ServiceRow] = []
    laps_failures: list[LAPSFailure] = []
    laps_successes = 0

    for result in results:
        all_rows.extend(result.rows)
        all_service_rows.extend(result.service_rows)

        if result.laps_result is not None:
            if result.laps_result is True:
                laps_successes += 1
            elif isinstance(result.laps_result, LAPSFailure):
                laps_failures.append(result.laps_result)

    return all_rows, all_service_rows, laps_failures, laps_successes


def _print_scan_stats(
    results: list[TargetResult],
    succeeded: int,
    failed: int,
    total_time: float,
    avg_time: float,
    skipped: int,
) -> None:
    """Print scan completion summary with task/service statistics."""
    task_rows = [r for result in results for r in result.rows if r.type not in ("FAILURE", "SKIPPED")]
    svc_rows = [r for result in results for r in result.service_rows]
    tier0 = sum(1 for r in task_rows if r.type == "TIER-0") + sum(1 for r in svc_rows if getattr(r, "type", "") == "TIER-0")
    creds = sum(1 for r in task_rows if r.decrypted_password) + sum(1 for r in svc_rows if getattr(r, "decrypted_password", None))

    print_scan_complete(
        succeeded, failed, total_time, avg_time, skipped,
        task_count=len(task_rows),
        service_count=len(svc_rows),
        tier0_count=tier0,
        creds_count=creds,
    )


