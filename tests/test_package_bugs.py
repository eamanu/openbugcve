import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from openbugcve import get_open_bugs, save_package_bugs


class PackageBugsTests(unittest.TestCase):
    def setUp(self):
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
        response = get.return_value
        response.json.return_value = self.data
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                save_package_bugs()
                with open("package_bugs.json", encoding="utf-8") as file:
                    self.assertEqual(json.load(file), self.data)
                self.assertEqual(
                    get_open_bugs(),
                    {
                        "open-package": {
                            "CVE-2024-1234": self.data["open-package"]["CVE-2024-1234"]
                        }
                    },
                )
            finally:
                os.chdir(original_directory)
        response.raise_for_status.assert_called_once_with()
        get.assert_called_once_with(
            "https://security-tracker.debian.org/tracker/data/json"
        )

    def test_get_open_bugs_filters_by_package_name(self):
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with open("package_bugs.json", "w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                result = get_open_bugs("open-package")
                self.assertEqual(
                    list(result),
                    ["open-package"],
                )
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    def test_http_error_is_propagated_without_writing(self, get):
        response = get.return_value
        response.raise_for_status.side_effect = RuntimeError("HTTP error")
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with self.assertRaisesRegex(RuntimeError, "HTTP error"):
                    save_package_bugs()
                self.assertFalse(os.path.exists("package_bugs.json"))
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "open-package"])
    def test_main_reads_file_without_request_unless_update_is_passed(self, get):
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with open("package_bugs.json", "w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                from openbugcve import main

                main()
                get.assert_not_called()
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "update"])
    def test_main_updates_file_when_update_is_passed(self, get):
        get.return_value.json.return_value = self.data
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                from openbugcve import main

                main()
                get.assert_called_once_with(
                    "https://security-tracker.debian.org/tracker/data/json"
                )
                with open("package_bugs.json", encoding="utf-8") as file:
                    self.assertEqual(json.load(file), self.data)
            finally:
                os.chdir(original_directory)

    @patch("openbugcve.requests.get")
    @patch("sys.argv", ["openbugcve", "open-package"])
    def test_main_prints_filtered_package_when_package_name_is_given(self, get):
        original_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            try:
                os.chdir(directory)
                with open("package_bugs.json", "w", encoding="utf-8") as file:
                    json.dump(self.data, file)
                from openbugcve import main

                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    main()

                self.assertEqual(
                    stdout.getvalue().strip(),
                    '{"open-package": {"CVE-2024-1234": {"description": "Open issue", "releases": {"stable": {"status": "resolved"}, "testing": {"status": "open"}}}}}',
                )
            finally:
                os.chdir(original_directory)


if __name__ == "__main__":
    unittest.main()
