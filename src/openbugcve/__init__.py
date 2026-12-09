import argparse
import json
from pathlib import Path
from typing import Dict

import requests

PACKAGE_BUGS_FILE = Path("package_bugs.json")


def save_package_bugs() -> None:
    print("saving package bugs... be patient")
    response = requests.get("https://security-tracker.debian.org/tracker/data/json")
    response.raise_for_status()
    package_bugs = response.json()
    with PACKAGE_BUGS_FILE.open("w", encoding="utf-8") as file:
        json.dump(package_bugs, file, ensure_ascii=False)


def get_open_bugs(package_name: str | None = None) -> Dict:
    print("Getting open bugs...")
    with PACKAGE_BUGS_FILE.open(encoding="utf-8") as file:
        all_bugs = json.load(file)
    open_bugs = {
        package: {
            cve: bug
            for cve, bug in bugs.items()
            if any(
                release.get("status") == "open"
                for release in bug.get("releases", {}).values()
            )
        }
        for package, bugs in all_bugs.items()
    }
    open_bugs = {
        package: bugs for package, bugs in open_bugs.items() if bugs
    }
    if package_name is not None:
        return {
            package: bugs
            for package, bugs in open_bugs.items()
            if package == package_name
        }
    return open_bugs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "arguments",
        nargs="*",
        metavar="PACKAGE|update",
        help="filter by package name; pass 'update' to refresh the local JSON",
    )
    args = parser.parse_args()
    update_requested = "update" in args.arguments
    package_names = [arg for arg in args.arguments if arg != "update"]
    if len(package_names) > 1:
        parser.error("pass at most one package name")
    if update_requested:
        save_package_bugs()

    package_name = package_names[0] if package_names else None
    open_bugs = get_open_bugs(package_name)
    if package_name is not None and package_name not in open_bugs:
        print(f"No open bugs found for package: {package_name}")
        return
    if package_name:
        for pkg, bugs in open_bugs.items():
            print(f"{pkg}: {bugs}")
    else:
        for pkg, bugs in open_bugs.items():
            print(f"{pkg}: {len(bugs)} open bugs")
        


if __name__ == "__main__":
    main()