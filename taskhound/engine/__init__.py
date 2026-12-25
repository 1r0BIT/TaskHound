# Engine package for task processing.
#
# This package provides the main processing functions for both online
# (live SMB) and offline (previously collected) task enumeration.

import importlib
from typing import TYPE_CHECKING, Any

# Re-export SMB functions for backward compatibility with tests that patch
# these at the engine module level (e.g., @patch("taskhound.engine.smb_connect"))
if TYPE_CHECKING:
    from ..smb.connection import smb_connect
    from ..smb.tasks import crawl_tasks
    from .async_runner import AsyncConfig, AsyncTaskHound, TargetResult, aggregate_results
    from .helpers import sort_tasks_by_priority
    from .offline import process_offline_directory
    from .online import process_target

# Submodules are imported on first attribute access so importing a light
# submodule (e.g. taskhound.engine.disk_loader) does not pull impacket/SMB.
_LAZY_IMPORTS = {
    "smb_connect": ("..smb.connection", "smb_connect"),
    "crawl_tasks": ("..smb.tasks", "crawl_tasks"),
    "AsyncConfig": (".async_runner", "AsyncConfig"),
    "AsyncTaskHound": (".async_runner", "AsyncTaskHound"),
    "TargetResult": (".async_runner", "TargetResult"),
    "aggregate_results": (".async_runner", "aggregate_results"),
    "sort_tasks_by_priority": (".helpers", "sort_tasks_by_priority"),
    "process_offline_directory": (".offline", "process_offline_directory"),
    "process_target": (".online", "process_target"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_IMPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr = target
    value = getattr(importlib.import_module(module_name, __package__), attr)
    globals()[name] = value
    return value


__all__ = [
    "process_target",
    "process_offline_directory",
    "sort_tasks_by_priority",
    "smb_connect",
    "crawl_tasks",
    # Async/parallel processing
    "AsyncConfig",
    "AsyncTaskHound",
    "TargetResult",
    "aggregate_results",
]
