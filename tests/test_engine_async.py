# Tests for async/parallel processing engine.

import threading
import time

import pytest

from taskhound.engine import async_runner
from taskhound.engine.async_runner import (
    AsyncConfig,
    AsyncTaskHound,
    TargetResult,
    aggregate_results,
)
from taskhound.laps import LAPSFailure
from taskhound.models.service import ServiceRow
from taskhound.models.task import TaskRow


# Mock process function that simulates target processing
def mock_process_target(
    target: str,
    all_rows: list[TaskRow],
    delay: float = 0.1,
    should_fail: bool = False,
    **kwargs,
) -> tuple[list[str], bool | None]:
    """Mock process_target for testing."""
    if should_fail:
        raise Exception(f"Simulated failure for {target}")

    time.sleep(delay)  # Simulate network I/O

    all_rows.append(TaskRow(
        host=target,
        type="TASK",
        path=f"\\Tasks\\{target}_task",
    ))

    lines = [f"[TASK] {target}: Found 1 task"]
    return lines, None


class TestAsyncConfig:
    """Tests for AsyncConfig dataclass."""

    def test_default_values(self):
        config = AsyncConfig()
        assert config.workers == 10
        assert config.rate_limit is None
        assert config.jitter is None

    def test_custom_values(self):
        config = AsyncConfig(workers=20, rate_limit=5.0, jitter=3.0)
        assert config.workers == 20
        assert config.rate_limit == 5.0
        assert config.jitter == 3.0


class TestTargetResult:
    """Tests for TargetResult dataclass."""

    def test_default_values(self):
        result = TargetResult(target="192.168.1.1", success=True)
        assert result.target == "192.168.1.1"
        assert result.success is True
        assert result.lines == []
        assert result.rows == []
        assert result.laps_result is None
        assert result.error is None
        assert result.elapsed_ms == 0.0

    def test_with_data(self):
        result = TargetResult(
            target="server01",
            success=True,
            lines=["line1", "line2"],
            rows=[{"host": "server01"}],
            elapsed_ms=150.5,
        )
        assert len(result.lines) == 2
        assert len(result.rows) == 1
        assert result.elapsed_ms == 150.5


class TestAsyncTaskHound:
    """Tests for AsyncTaskHound parallel processor."""

    def test_sequential_mode(self):
        """Test --threads 1 behaves like original sequential processing."""
        config = AsyncConfig(workers=1)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2", "host3"]
        results = engine.run(
            targets,
            mock_process_target,
            delay=0.01,
        )

        assert len(results) == 3
        assert all(r.success for r in results)
        assert all(len(r.rows) == 1 for r in results)

    def test_sequential_mode_with_jitter(self, monkeypatch):
        """Test jitter adds delay between hosts in sequential mode."""
        jitter_seconds = 0.2
        config = AsyncConfig(workers=1, jitter=jitter_seconds)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2", "host3"]
        jitter_values = iter([0.05, 0.07])
        uniform_calls: list[tuple[float, float]] = []
        sleep_calls: list[float] = []
        events: list[tuple[str, object]] = []

        def fake_uniform(low, high):
            uniform_calls.append((low, high))
            return next(jitter_values)

        def fake_sleep(seconds):
            sleep_calls.append(seconds)
            events.append(("sleep", seconds))

        def process(target, all_rows, **kwargs):
            events.append(("process", target))
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}_task"))
            return [f"[TASK] {target}: Found 1 task"], None

        monkeypatch.setattr(async_runner.random, "uniform", fake_uniform)
        monkeypatch.setattr(async_runner.time, "sleep", fake_sleep)

        results = engine.run(targets, process)

        assert len(results) == 3
        assert all(r.success for r in results)
        # Jitter applies between hosts (not before first), so exactly 2 delays for 3 hosts
        assert uniform_calls == [(0, jitter_seconds), (0, jitter_seconds)]
        assert sleep_calls == [0.05, 0.07]
        assert events == [
            ("process", "host1"),
            ("sleep", 0.05),
            ("process", "host2"),
            ("sleep", 0.07),
            ("process", "host3"),
        ]

    def test_parallel_mode(self):
        """Test parallel processing with multiple workers."""
        config = AsyncConfig(workers=3)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2", "host3", "host4", "host5"]
        barrier = threading.Barrier(3, timeout=10)
        state_lock = threading.Lock()
        active = 0
        max_active = 0
        next_call = 0

        def tracking_process(target, all_rows, **kwargs):
            nonlocal active, max_active, next_call
            with state_lock:
                call_index = next_call
                next_call += 1
                active += 1
                max_active = max(max_active, active)
            try:
                if call_index < 3:
                    barrier.wait()
                time.sleep(0.1)
                all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}_task"))
                return [f"[TASK] {target}: Found 1 task"], None
            finally:
                with state_lock:
                    active -= 1

        start = time.perf_counter()
        results = engine.run(targets, tracking_process)
        elapsed = time.perf_counter() - start

        assert len(results) == 5
        assert all(r.success for r in results)
        # Barrier guarantees the first 3 targets overlap deterministically.
        assert max_active == 3, f"Parallel workers did not overlap: max_active={max_active}"
        # Generous upper bound for slow CI; concurrency is proven by max_active above.
        assert elapsed < 3.0, f"Parallel processing took too long: {elapsed}s"

    def test_handles_failures(self):
        """Test that failures are captured but don't stop processing."""
        config = AsyncConfig(workers=2)
        engine = AsyncTaskHound(config)

        def failing_process(target, all_rows, **kwargs):
            if target == "fail_host":
                raise Exception("Simulated failure")
            return [f"OK: {target}"], None

        targets = ["host1", "fail_host", "host2"]
        results = engine.run(targets, failing_process)

        assert len(results) == 3

        successes = [r for r in results if r.success]
        failures = [r for r in results if not r.success]

        assert len(successes) == 2
        assert len(failures) == 1
        assert failures[0].target == "fail_host"
        assert "Simulated failure" in failures[0].error

    def test_empty_targets(self):
        """Test handling of empty target list."""
        engine = AsyncTaskHound()
        results = engine.run([], mock_process_target)
        assert results == []

    def test_rate_limiting(self):
        """Test that rate limiting slows down processing."""
        # 2 targets/second = 0.5s between targets
        config = AsyncConfig(workers=10, rate_limit=2.0)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2", "host3"]

        start = time.perf_counter()
        results = engine.run(
            targets,
            mock_process_target,
            delay=0.01,  # Very fast processing
        )
        elapsed = time.perf_counter() - start

        assert len(results) == 3
        # 3 targets at 2/sec should take ~1.0s minimum
        # First target starts immediately, then 0.5s, 0.5s for next two
        assert elapsed >= 0.8, f"Rate limiting not working: {elapsed}s"
        # Generous upper bound for slow CI; minimum gap still proves rate limiting.
        assert elapsed < 4.0, f"Rate limiter blocking too long: {elapsed}s"

    def test_sequential_rate_limiting(self):
        """Sequential scans must honor rate_limit, not only jitter."""
        interval = 0.1  # 10 targets/second
        config = AsyncConfig(workers=1, rate_limit=1.0 / interval)
        engine = AsyncTaskHound(config)
        starts: list[float] = []

        def immediate_process(target, all_rows, **kwargs):
            starts.append(time.perf_counter())
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}_task"))
            return [f"OK: {target}"], None

        targets = ["host1", "host2", "host3", "host4"]
        start = time.perf_counter()
        results = engine.run(targets, immediate_process)
        elapsed = time.perf_counter() - start

        assert len(results) == 4
        assert [r.target for r in results] == targets
        # 4 targets at 10/s: first immediate, 3 gaps of 0.1s
        assert elapsed >= 3 * interval - 0.02, f"Sequential rate limit not honored: {elapsed}s"
        gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
        assert min(gaps) >= interval - 0.02, f"Sequential start gap too small: {gaps}"

    def test_parallel_rate_limit_no_burst(self):
        """Parallel workers must start evenly spaced, even with varied durations."""
        interval = 0.1  # 10 targets/second
        config = AsyncConfig(workers=4, rate_limit=1.0 / interval)
        engine = AsyncTaskHound(config)
        starts: list[float] = []
        lock = threading.Lock()
        durations = [0.02, 0.12, 0.05, 0.15, 0.03, 0.13, 0.04, 0.11]

        def varied_process(target, all_rows, **kwargs):
            with lock:
                starts.append(time.perf_counter())
            idx = int(target.removeprefix("host"))
            time.sleep(durations[idx])
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}_task"))
            return [f"OK: {target}"], None

        targets = [f"host{i}" for i in range(len(durations))]
        results = engine.run(targets, varied_process)

        assert len(results) == len(targets)
        assert all(r.success for r in results)
        starts.sort()
        gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
        assert min(gaps) >= interval - 0.02, f"Parallel burst detected: gaps={gaps}"
        assert starts[-1] - starts[0] >= (len(targets) - 1) * interval - 0.02

    def test_rows_collected_per_target(self):
        """Test that each target gets its own row collector."""
        config = AsyncConfig(workers=3)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2", "host3"]
        results = engine.run(
            targets,
            mock_process_target,
            delay=0.01,
        )

        # Each result should have exactly 1 row
        for result in results:
            assert len(result.rows) == 1
            assert result.rows[0].host == result.target

    def test_thread_safety_of_output_lock(self):
        """Test that output lock prevents interleaving."""
        config = AsyncConfig(workers=5)
        engine = AsyncTaskHound(config)

        output_order = []
        lock = threading.Lock()

        def tracking_process(target, all_rows, **kwargs):
            # Simulate some work
            time.sleep(0.05)
            with lock:
                output_order.append(target)
            return [target], None

        targets = [f"host{i}" for i in range(10)]
        results = engine.run(targets, tracking_process)

        assert len(results) == 10
        assert len(output_order) == 10
        # All targets should be processed (order may vary due to parallelism)
        assert set(output_order) == set(targets)


class TestAggregateResults:
    """Tests for aggregate_results function."""

    def test_aggregates_rows(self):
        results = [
            TargetResult(target="h1", success=True, rows=[{"host": "h1"}]),
            TargetResult(target="h2", success=True, rows=[{"host": "h2"}, {"host": "h2_2"}]),
        ]

        all_rows, _svc_rows, laps_failures, laps_successes = aggregate_results(results)

        assert len(all_rows) == 3
        assert laps_successes == 0
        assert laps_failures == []

    def test_aggregates_laps_results(self):
        failure = LAPSFailure(
            hostname="badhost",
            failure_type="no_password",
            message="No LAPS password found",
        )

        results = [
            TargetResult(target="h1", success=True, laps_result=True),
            TargetResult(target="h2", success=False, laps_result=failure),
            TargetResult(target="h3", success=True, laps_result=True),
        ]

        all_rows, _svc_rows, laps_failures, laps_successes = aggregate_results(results)

        assert laps_successes == 2
        assert len(laps_failures) == 1
        assert laps_failures[0].hostname == "badhost"

    def test_handles_mixed_results(self):
        results = [
            TargetResult(target="h1", success=True, rows=[{"a": 1}]),
            TargetResult(target="h2", success=False, error="failed", rows=[]),
            TargetResult(target="h3", success=True, rows=[{"b": 2}]),
        ]

        all_rows, _, _, _ = aggregate_results(results)

        assert len(all_rows) == 2


class TestCacheThreadSafety:
    """Tests for thread-safe cache access during parallel processing."""

    def test_concurrent_cache_writes(self, tmp_path):
        """Test that multiple threads can write to cache simultaneously."""
        from taskhound.utils.cache_manager import CacheManager

        cache = CacheManager(ttl_hours=1, enabled=True, cache_file=tmp_path / "cache.db")
        errors = []
        write_count = 0
        lock = threading.Lock()

        def writer_thread(thread_id):
            nonlocal write_count
            try:
                for i in range(100):
                    key = f"key_{i}"
                    cache.set(f"thread_{thread_id}", key, f"value_{i}")
                    # Also read to simulate real usage
                    cache.get(f"thread_{thread_id}", key)
                with lock:
                    write_count += 100
            except Exception as e:
                with lock:
                    errors.append(f"Thread {thread_id}: {e}")

        try:
            threads = [threading.Thread(target=writer_thread, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            assert errors == [], f"Errors during concurrent writes: {errors}"
            assert write_count == 1000
        finally:
            cache.close()

    def test_concurrent_cache_reads(self, tmp_path):
        """Test that multiple threads can read from cache simultaneously."""
        from taskhound.utils.cache_manager import CacheManager

        cache = CacheManager(ttl_hours=1, enabled=True, cache_file=tmp_path / "cache.db")

        try:
            # Pre-populate cache
            for i in range(100):
                cache.set("shared", f"key_{i}", f"value_{i}")

            read_values = []
            lock = threading.Lock()

            def reader_thread(thread_id):
                local_values = []
                for i in range(100):
                    val = cache.get("shared", f"key_{i}")
                    if val:
                        local_values.append(val)
                with lock:
                    read_values.extend(local_values)

            threads = [threading.Thread(target=reader_thread, args=(i,)) for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            # Each thread should read all 100 values
            assert len(read_values) == 1000
        finally:
            cache.close()

    def test_cache_with_async_engine(self, tmp_path):
        """Test cache access from within async engine workers."""
        from taskhound.utils.cache_manager import CacheManager

        cache = CacheManager(ttl_hours=1, enabled=True, cache_file=tmp_path / "cache.db")

        try:
            def process_with_cache(target, all_rows, **kwargs):
                # Simulate SID resolution caching
                cached = cache.get("sids", target)
                if not cached:
                    # Simulate LDAP lookup
                    time.sleep(0.01)
                    cache.set("sids", target, f"S-1-5-21-{target}")

                all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}", computer_sid=cache.get("sids", target)))
                return [f"Processed {target}"], None

            config = AsyncConfig(workers=5)
            engine = AsyncTaskHound(config)

            targets = [f"host{i}" for i in range(20)]
            results = engine.run(targets, process_with_cache)

            assert len(results) == 20
            assert all(r.success for r in results)

            # Verify all SIDs were cached
            for i in range(20):
                assert cache.get("sids", f"host{i}") is not None
        finally:
            cache.close()


class TestRealisticScenarios:
    """Tests simulating real-world scanning scenarios."""

    def test_mixed_success_and_timeout(self):
        """Simulate some hosts timing out while others succeed."""
        def flaky_process(target, all_rows, **kwargs):
            if "timeout" in target:
                time.sleep(0.5)  # Simulate slow host
                raise Exception("Connection timeout")
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}", type="TASK"))
            return [f"OK: {target}"], None

        config = AsyncConfig(workers=3)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2_timeout", "host3", "host4_timeout", "host5"]
        results = engine.run(targets, flaky_process)

        assert len(results) == 5
        successes = [r for r in results if r.success]
        failures = [r for r in results if not r.success]

        assert len(successes) == 3
        assert len(failures) == 2
        assert all("timeout" in r.target for r in failures)

    def test_laps_results_aggregation(self):
        """Test LAPS success/failure tracking across parallel workers."""
        def laps_process(target, all_rows, **kwargs):
            if "nolaps" in target:
                failure = LAPSFailure(
                    hostname=target,
                    failure_type="no_password",
                    message="No LAPS password found",
                )
                return [], failure
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}"))
            return [f"LAPS OK: {target}"], True  # True = LAPS success

        config = AsyncConfig(workers=4)
        engine = AsyncTaskHound(config)

        targets = ["host1", "host2_nolaps", "host3", "host4_nolaps", "host5"]
        results = engine.run(targets, laps_process)

        all_rows, _svc_rows, laps_failures, laps_successes = aggregate_results(results)

        assert laps_successes == 3
        assert len(laps_failures) == 2
        assert all("nolaps" in f.hostname for f in laps_failures)

    def test_high_volume_parallel(self):
        """Test processing many targets in parallel."""
        processed = []
        lock = threading.Lock()
        barrier = threading.Barrier(20, timeout=10)
        active = 0
        max_active = 0
        next_call = 0

        def fast_process(target, all_rows, **kwargs):
            nonlocal active, max_active, next_call
            with lock:
                call_index = next_call
                next_call += 1
                active += 1
                max_active = max(max_active, active)
            try:
                if call_index < 20:
                    barrier.wait()
                time.sleep(0.01)  # Small delay
                with lock:
                    processed.append(target)
                all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}"))
                return [target], None
            finally:
                with lock:
                    active -= 1

        config = AsyncConfig(workers=20)
        engine = AsyncTaskHound(config)

        targets = [f"host{i:03d}" for i in range(100)]

        start = time.perf_counter()
        results = engine.run(targets, fast_process)
        elapsed = time.perf_counter() - start

        assert len(results) == 100
        assert all(r.success for r in results)
        assert set(processed) == set(targets)
        # Barrier guarantees all 20 workers overlap on the first batch.
        assert max_active == 20, f"Worker pool underutilized: max_active={max_active}"
        # Generous upper bound for slow CI; concurrency is proven by max_active above.
        assert elapsed < 5.0, f"High volume took too long: {elapsed}s"

    def test_rate_limit_accuracy(self):
        """Test that rate limiting is approximately accurate."""
        config = AsyncConfig(workers=10, rate_limit=10.0)  # 10/sec
        engine = AsyncTaskHound(config)

        targets = [f"host{i}" for i in range(10)]

        start = time.perf_counter()
        results = engine.run(
            targets,
            mock_process_target,
            delay=0.001,  # Near-instant processing
        )
        elapsed = time.perf_counter() - start

        assert len(results) == 10
        # 10 targets at 10/sec should take ~0.9s (first one is immediate)
        # Allow some variance
        assert elapsed >= 0.7, f"Rate limiting too fast: {elapsed}s"
        # Generous upper bound for slow CI; minimum elapsed still proves rate limiting.
        assert elapsed < 5.0, f"Rate limiting too slow: {elapsed}s"


class TestSharedWorkerSemantics:
    """Failure/skip/row handling is identical in parallel and sequential modes."""

    @pytest.mark.parametrize("workers", [1, 4])
    def test_failure_and_skip_rows(self, workers):
        def process(target, all_rows, **kwargs):
            if target == "bad":
                all_rows.append(TaskRow.failure(target, "Connection refused"))
            elif target == "dup":
                all_rows.append(TaskRow.skipped(target, "duplicate of host1"))
            else:
                all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}"))
            return [target], None

        engine = AsyncTaskHound(AsyncConfig(workers=workers))
        results = {r.target: r for r in engine.run(["ok", "bad", "dup"], process)}

        assert results["ok"].success is True
        assert results["ok"].skipped is False
        assert results["bad"].success is False
        assert results["bad"].skipped is False
        assert results["bad"].error == "Connection refused"
        assert results["dup"].success is False
        assert results["dup"].skipped is True
        assert results["dup"].error is None
        assert engine._succeeded == 1
        assert engine._failed == 1
        assert engine._skipped == 1

    @pytest.mark.parametrize("workers", [1, 4])
    def test_exception_preserves_partial_rows_and_counts_failure(self, workers):
        def process(target, all_rows, **kwargs):
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}"))
            if target == "boom":
                raise RuntimeError("boom")
            return [target], None

        engine = AsyncTaskHound(AsyncConfig(workers=workers))
        results = {r.target: r for r in engine.run(["ok", "boom"], process)}

        assert results["ok"].success is True
        assert results["boom"].success is False
        assert "boom" in results["boom"].error
        assert len(results["boom"].rows) == 1
        assert engine._succeeded == 1
        assert engine._failed == 1

    @pytest.mark.parametrize("workers", [1, 4])
    def test_service_rows_collected_per_target(self, workers):
        def process(target, all_rows, all_service_rows=None, **kwargs):
            assert all_service_rows is not None
            all_service_rows.append(
                ServiceRow(host=target, service_name=f"Svc_{target}", start_name="CORP\\svc")
            )
            return [target], None

        engine = AsyncTaskHound(AsyncConfig(workers=workers))
        results = engine.run(["host1", "host2"], process, all_service_rows=[])

        by_target = {r.target: r for r in results}
        assert by_target["host1"].service_rows[0].service_name == "Svc_host1"
        assert by_target["host2"].service_rows[0].service_name == "Svc_host2"


class TestSequentialServiceRows:
    """Test that _run_sequential populates result.service_rows."""

    def test_sequential_populates_service_rows(self):
        """Workers=1 (sequential mode) should collect service_rows per target."""
        config = AsyncConfig(workers=1)
        engine = AsyncTaskHound(config)

        def process_with_services(target, all_rows, all_service_rows=None, **kwargs):
            """Fake process function that appends a ServiceRow."""
            all_rows.append(TaskRow(host=target, path=f"\\Tasks\\{target}_task"))
            if all_service_rows is not None:
                all_service_rows.append(
                    ServiceRow(host=target, service_name=f"Svc_{target}", start_name="CORP\\svcuser")
                )
            return [f"OK: {target}"], None

        results = engine.run(
            ["host1"],
            process_with_services,
            all_service_rows=[],  # This will be overridden per-target by the engine
        )

        assert len(results) == 1
        assert results[0].success
        assert len(results[0].service_rows) == 1, (
            "Sequential mode should populate result.service_rows"
        )
        assert results[0].service_rows[0].service_name == "Svc_host1"

    def test_sequential_service_rows_aggregation(self):
        """Verify aggregate_results collects service_rows from sequential results."""
        config = AsyncConfig(workers=1)
        engine = AsyncTaskHound(config)

        def process_with_services(target, all_rows, all_service_rows=None, **kwargs):
            if all_service_rows is not None:
                all_service_rows.append(
                    ServiceRow(host=target, service_name=f"Svc_{target}", start_name="CORP\\svc")
                )
            return [f"OK: {target}"], None

        results = engine.run(
            ["host1", "host2", "host3"],
            process_with_services,
            all_service_rows=[],
        )

        all_rows, all_svc_rows, _, _ = aggregate_results(results)
        assert len(all_svc_rows) == 3, (
            "aggregate_results should collect all service_rows across targets"
        )
