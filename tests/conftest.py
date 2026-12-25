"""
Pytest configuration and shared fixtures for TaskHound tests.
"""

import pytest


@pytest.fixture(autouse=True)
def isolate_user_environment(tmp_path_factory, monkeypatch):
    """Run each test with an isolated HOME and cwd."""
    home = tmp_path_factory.mktemp("home")
    cwd = tmp_path_factory.mktemp("cwd")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(cwd)


@pytest.fixture(autouse=True)
def cleanup_cache():
    """
    Automatically clean up the global cache after each test.

    This prevents ResourceWarning: unclosed database errors in tests.
    """
    yield  # Let the test run

    # Clean up the global cache after each test
    from taskhound.utils.cache_manager import get_cache

    cache = get_cache()
    if cache:
        cache.close()


@pytest.fixture
def sample_output_dir(tmp_path):
    """Create temporary directory for test outputs."""
    output_dir = tmp_path / "live_test_output"
    output_dir.mkdir()
    return output_dir


@pytest.fixture
def sample_dpapi_key():
    """Sample DPAPI key for testing."""
    return "0x51e43225e5b43b25d3768a2ae7f99934cb35d3ea"


@pytest.fixture
def sample_task_xml():
    """Sample task XML for parsing tests."""
    return """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2023-01-15T10:30:00</Date>
    <Author>DOMAIN\\Administrator</Author>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-21-123456789-123456789-123456789-500</UserId>
      <LogonType>Password</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions>
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-File C:\\Scripts\\backup.ps1</Arguments>
    </Exec>
  </Actions>
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2023-01-15T02:00:00</StartBoundary>
    </TimeTrigger>
  </Triggers>
</Task>"""


@pytest.fixture
def mock_smb_connection(mocker):
    """Mock SMB connection to avoid real network calls."""
    mock_conn = mocker.MagicMock()
    mock_conn.listPath.return_value = []
    return mock_conn
