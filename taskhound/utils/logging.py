# Logging utilities - delegates to the rich console.
#
# Compatibility facade over taskhound.utils.console. All verbosity state lives
# in console.py; this module keeps no duplicate flags. The legacy `_VERBOSE`
# and `_DEBUG` attributes are exposed read-only through module __getattr__ for
# callers that still inspect them.
#
# Semantics:
# - status() and error() always print.
# - warn() prints unless verbose_only=True and verbosity is off.
# - good() and info() are verbose-gated by default (legacy TaskHound output),
#   and honor verbose_only=False to print unconditionally.
# - debug() prints when debug is enabled through set_verbosity() or the
#   DEBUG / TASKHOUND_DEBUG environment variables.

from . import console as _console


def set_verbosity(verbose: bool, debug_flag: bool) -> None:
    """Set verbosity for the shared console state.

    Updates/clears both the verbose and debug flags together. The
    DEBUG/TASKHOUND_DEBUG environment variables are read dynamically by the
    console and are never written or cleared here.
    """
    _console.set_verbosity(verbose, debug_flag)


def status(msg: str) -> None:
    """Always print status message (concise output)."""
    _console.status(msg)


def good(msg: str, verbose_only: bool = True) -> None:
    """Print success message.

    Unlike console.good, the legacy logging facade is verbose-gated by
    default. Pass ``verbose_only=False`` to print unconditionally.
    """
    _console.good(msg, verbose_only=verbose_only)


def warn(msg: str, verbose_only: bool = False) -> None:
    """Print warning message.

    Args:
        msg: Message to print
        verbose_only: If True, only print in verbose mode
    """
    _console.warn(msg, verbose_only=verbose_only)


def error(msg: str) -> None:
    """Always print error message."""
    _console.error(msg)


def info(msg: str, verbose_only: bool = True) -> None:
    """Print info message.

    Unlike console.info, the legacy logging facade is verbose-gated by
    default. Pass ``verbose_only=False`` to print unconditionally.
    """
    _console.info(msg, verbose_only=verbose_only)


def debug(msg: str, exc_info: bool = False) -> None:
    """Print debug message when debug verbosity or env flag is enabled."""
    _console.debug(msg, exc_info=exc_info)


def __getattr__(name: str) -> bool:
    """Expose legacy read-only verbosity flags from the shared console state."""
    if name == "_VERBOSE":
        return _console._is_verbose()
    if name == "_DEBUG":
        return _console._is_debug()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
