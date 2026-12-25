import io
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

from taskhound.auth import AuthContext
from taskhound.engine import process_target
from taskhound.models.task import TaskType
from taskhound.output.summary import print_summary_table
from taskhound.utils.logging import set_verbosity


class TestLoggingOutput(unittest.TestCase):

    def setUp(self):
        # Reset verbosity and isolate debug env vars
        set_verbosity(False, False)
        self._saved_env = {
            name: os.environ.get(name) for name in ("DEBUG", "TASKHOUND_DEBUG")
        }
        for name in self._saved_env:
            os.environ.pop(name, None)
        self.capturedOutput = io.StringIO()
        sys.stdout = self.capturedOutput

    def tearDown(self):
        sys.stdout = sys.__stdout__
        for name, value in self._saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    @patch("taskhound.engine.online.smb_connect")
    @patch("taskhound.engine.online.crawl_tasks")
    def test_concise_output_success(self, mock_crawl, mock_connect):
        # Mock success
        mock_connect.return_value = MagicMock()
        mock_crawl.return_value = []

        auth = AuthContext(username="user", password="pass", domain="domain")
        all_rows = []
        process_target("target", all_rows, auth=auth)

        output = self.capturedOutput.getvalue()
        self.assertIn("[Collecting] target ...", output)
        self.assertIn("[Collected] target: 0 Tasks, N/A Privileged", output)
        # Should NOT contain verbose logs
        self.assertNotIn("Connected via SMB", output)

    @patch("taskhound.engine.online.smb_connect")
    def test_concise_output_failure(self, mock_connect):
        # Mock failure
        mock_connect.side_effect = Exception("Connection failed")

        auth = AuthContext(username="user", password="pass", domain="domain")
        all_rows = []
        process_target("target", all_rows, auth=auth)

        output = self.capturedOutput.getvalue()
        self.assertIn("[Collecting] target [-] (Connection failed)", output)

        # Verify failure row added
        self.assertEqual(len(all_rows), 1)
        self.assertEqual(all_rows[0].type, TaskType.FAILURE.value)
        self.assertEqual(all_rows[0].reason, "SMB connection failed: Connection failed")

    def test_summary_table_failure(self):
        all_rows = [
            {"host": "host1", "type": "TASK"},
            {"host": "host2", "type": "FAILURE", "reason": "Unreachable"}
        ]

        print_summary_table(all_rows)
        output = self.capturedOutput.getvalue()

        self.assertIn("host1", output)
        self.assertIn("host2", output)
        # New format uses separate tables for successes and failures
        self.assertIn("TASK SUMMARY", output)
        self.assertIn("FAILED HOSTS", output)
        self.assertIn("Unreachable", output)

    def test_verbosity_flags(self):
        from taskhound.utils.logging import debug, good, info

        # Test default (Quiet)
        set_verbosity(False, False)
        info("Info message")
        good("Good message")
        debug("Debug message")
        output = self.capturedOutput.getvalue()
        self.assertEqual(output, "") # Nothing should be printed

        # Test Verbose
        self.capturedOutput.truncate(0)
        self.capturedOutput.seek(0)
        set_verbosity(True, False)
        info("Info message")
        good("Good message")
        debug("Debug message")
        output = self.capturedOutput.getvalue()
        self.assertIn("Info message", output)
        self.assertIn("Good message", output)
        self.assertNotIn("Debug message", output)

        # Test Debug
        self.capturedOutput.truncate(0)
        self.capturedOutput.seek(0)
        set_verbosity(False, True)
        info("Info message")
        good("Good message")
        debug("Debug message")
        output = self.capturedOutput.getvalue()
        self.assertIn("Info message", output)
        self.assertIn("Good message", output)
        self.assertIn("Debug message", output)

    def test_error_function(self):
        """Test error function always prints regardless of verbosity."""
        from taskhound.utils.logging import error

        # Error should print even in quiet mode
        set_verbosity(False, False)
        self.capturedOutput.truncate(0)
        self.capturedOutput.seek(0)
        error("Error message")
        output = self.capturedOutput.getvalue()
        self.assertIn("Error message", output)

    def test_verbosity_state_shared_with_console(self):
        """logging and console must share one verbosity state (no duplicate flags)."""
        from taskhound.utils import console
        from taskhound.utils import logging as log_mod

        set_verbosity(True, False)
        self.assertTrue(console._is_verbose())
        self.assertFalse(console._is_debug())
        self.assertTrue(log_mod._VERBOSE)  # legacy read-only attribute
        self.assertFalse(log_mod._DEBUG)

        set_verbosity(False, True)
        self.assertTrue(console._is_verbose())
        self.assertTrue(console._is_debug())
        self.assertTrue(log_mod._VERBOSE)
        self.assertTrue(log_mod._DEBUG)

        set_verbosity(False, False)
        self.assertFalse(console._is_verbose())
        self.assertFalse(console._is_debug())
        self.assertFalse(log_mod._VERBOSE)
        self.assertFalse(log_mod._DEBUG)
        # set_verbosity must never write debug env vars
        self.assertNotIn("DEBUG", os.environ)
        self.assertNotIn("TASKHOUND_DEBUG", os.environ)

    def test_good_and_info_honor_verbose_only(self):
        """Logging good/info default to verbose-gated and honor verbose_only."""
        from taskhound.utils import logging as log_mod

        with patch("taskhound.utils.console.console") as mock_console:
            # Default legacy behavior: verbose-gated when quiet
            log_mod.good("quiet good")
            log_mod.info("quiet info")
            mock_console.print.assert_not_called()

            # Explicit verbose_only=False prints unconditionally
            log_mod.good("forced good", verbose_only=False)
            log_mod.info("forced info", verbose_only=False)
            self.assertEqual(mock_console.print.call_count, 2)

            mock_console.reset_mock()
            set_verbosity(True, False)
            log_mod.good("verbose good", verbose_only=True)
            log_mod.info("verbose info", verbose_only=True)
            self.assertEqual(mock_console.print.call_count, 2)

    def test_debug_env_enables_debug_output(self):
        """DEBUG / TASKHOUND_DEBUG env vars enable debug output without set_verbosity."""
        from taskhound.utils.logging import debug

        for env_name in ("DEBUG", "TASKHOUND_DEBUG"):
            with self.subTest(env=env_name):
                set_verbosity(False, False)
                os.environ[env_name] = "1"
                try:
                    with patch("taskhound.utils.console.console") as mock_console:
                        debug("Debug from env")
                        mock_console.print.assert_called_once()
                finally:
                    os.environ.pop(env_name, None)

            # set_verbosity clears its own state without touching env vars
            os.environ[env_name] = "1"
            try:
                set_verbosity(False, False)
                self.assertEqual(os.environ[env_name], "1")
            finally:
                os.environ.pop(env_name, None)


if __name__ == "__main__":
    unittest.main()
