"""Utilities for reading Debian security tracker package bug data."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import requests

PACKAGE_BUGS_PATH = Path("package_bugs.json")
TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"


def _get_open_cves(package_data: dict[str, Any]) -> dict[str, Any]:
    """Return only CVEs whose releases include at least one open issue."""
    open_cves: dict[str, Any] = {}
    for cve_id, details in package_data.items():
        releases = details.get("releases", {})
        if any(release.get("status") == "open" for release in releases.values()):
            open_cves[cve_id] = details
    return open_cves


def save_package_bugs(
    url: str = TRACKER_URL,
    path: str | Path = PACKAGE_BUGS_PATH,
) -> dict[str, Any]:
    """Download the Debian security tracker JSON and save it locally."""
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    package_bugs = response.json()
    with Path(path).open("w", encoding="utf-8") as file:
        json.dump(package_bugs, file)
    return package_bugs


def get_open_bugs(
    package_name: str | None = None, path: str | Path = PACKAGE_BUGS_PATH
) -> dict[str, dict[str, Any]]:
    """Read saved tracker data and return packages with at least one open issue."""
    with Path(path).open(encoding="utf-8") as file:
        data = json.load(file)

    if package_name is not None:
        package_data = data.get(package_name, {})
        return (
            {package_name: _get_open_cves(package_data)}
            if _get_open_cves(package_data)
            else {}
        )

    open_packages: dict[str, dict[str, Any]] = {}
    for current_package, package_data in data.items():
        open_cves = _get_open_cves(package_data)
        if open_cves:
            open_packages[current_package] = open_cves
    return open_packages


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for retrieving or refreshing Debian package bug data."""
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(json.dumps(get_open_bugs(), sort_keys=True))
        return

    if args[0] == "update":
        save_package_bugs()
        return

    package_name = args[0]
    print(json.dumps(get_open_bugs(package_name), sort_keys=True))


__all__ = ["get_open_bugs", "main", "save_package_bugs"]
