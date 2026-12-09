"""Tests for the openbugcve package."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest

from openbugcve import get_open_bugs, save_package_bugs


class PackageBugsTests(unittest.TestCase):
    """Validate saving, reading, and filtering package bug metadata."""

    def setUp(self):
        """Set up a fixture package bug dataset for the tests."""
        self.data = {
            "open-package": {
                "CVE-2024-1234": {
                    "description": "Open issue",
                    "releases": {
                        "stable": {"status": "resolved"},
                        "testing": {"status": "open"},
                    },
                },
                "CVE-2024-5678": {
                    "description": "Resolved issue",
                    "releases": {"stable": {"status": "resolved"}},
                },
            },
            "closed-package": {
                "CVE-2024-9876": {
                    "description": "Resolved issue",
                    "releases": {"stable": {"status": "resolved"}},
                }
            },
        }

    @patch("openbugcve.requests.get")
    def test_saves_json_and_get_open_bugs_reads_the_saved_file(self, get):
        """Saving refreshes the cached JSON and reading filters open CVEs."""
        response = get.return_value
        response.json.return_value = self.data
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                save_package_bugs()
                with Path("package_bugs.json").open(encoding="utf-8") as file:
                    assert json.load(file) == self.data
                expected_value = {
                    "open-package": {
                        "CVE-2024-1234": self.data["open-package"]["CVE-2024-1234"]
                    }
                }
                assert get_open_bugs() == expected_value
            finally:
                os.chdir(original_directory)
        response.raise_for_status.assert_called_once_with()
        get.assert_called_once_with(
            "https://security-tracker.debian.org/tracker/data/json",
            timeout=30,
        )

    def test_get_open_bugs_filters_by_package_name(self):
        """The filter by package name returns only the requested package."""
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with Path("package_bugs.json").open("w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                result = get_open_bugs("open-package")
                assert list(result) == ["open-package"]
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    def test_http_error_is_propagated_without_writing(self, get):
        """HTTP failures are raised without leaving a stale cache behind."""
        response = get.return_value
        response.raise_for_status.side_effect = RuntimeError("HTTP error")
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with pytest.raises(RuntimeError, match="HTTP error"):
                    save_package_bugs()
                assert not Path("package_bugs.json").exists()
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "open-package"])
    def test_main_reads_file_without_request_unless_update_is_passed(self, get):
        """Reading the cached file should not hit the network by default."""
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with Path("package_bugs.json").open("w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                from openbugcve import main

                main()
                get.assert_not_called()
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "update"])
    def test_main_updates_file_when_update_is_passed(self, get):
        """The update flag refreshes the cache by calling the tracker URL."""
        get.return_value.json.return_value = self.data
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                from openbugcve import main

                main()
                get.assert_called_once_with(
                    "https://security-tracker.debian.org/tracker/data/json",
                    timeout=30,
                )
                with Path("package_bugs.json").open(encoding="utf-8") as file:
                    assert json.load(file) == self.data
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "open-package"])
    def test_main_prints_filtered_package_when_package_name_is_given(self, get):
        """The CLI prints only the requested package and its open CVEs."""
        original_directory = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with Path("package_bugs.json").open("w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                from openbugcve import main

                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    main()

                expected_output = (
                    '{"open-package": {"CVE-2024-1234": {'
                    '"description": "Open issue", "releases": {'
                    '"stable": {"status": "resolved"}, '
                    '"testing": {"status": "open"}}}}}'
                )
                assert stdout.getvalue().strip() == expected_output
                get.assert_not_called()
            finally:
                os.chdir(original_directory)


if __name__ == "__main__":
    unittest.main()
