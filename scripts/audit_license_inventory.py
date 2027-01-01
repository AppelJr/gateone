#!/usr/bin/env python3
"""Fail-closed completeness audit for installed Python and locked npm licenses.

This checks metadata coverage only. It does not issue a legal compatibility opinion.
"""
from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--npm-lock", type=Path, required=True)
    parser.add_argument("--python-inventory", type=Path, required=True)
    args = parser.parse_args()

    lock = json.loads(args.npm_lock.read_text(encoding="utf-8"))
    npm_packages = {
        name: metadata
        for name, metadata in lock.get("packages", {}).items()
        if name.startswith("node_modules/")
    }
    npm_missing = sorted(
        name for name, metadata in npm_packages.items()
        if not metadata.get("license")
    )

    python_items = json.loads(args.python_inventory.read_text(encoding="utf-8"))
    project = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared_python = []
    for dependency in project.get("dependencies", []):
        declared_python.append({"group": "runtime", "specifier": dependency})
    for group, dependencies in project.get("optional-dependencies", {}).items():
        for dependency in dependencies:
            declared_python.append({"group": group, "specifier": dependency})
    installed_names = {
        str(item.get("Name", item.get("name", ""))).lower().replace("_", "-")
        for item in python_items
    }
    optional_not_installed = sorted(
        dependency["specifier"]
        for dependency in declared_python
        if dependency["group"] != "runtime"
        and dependency["specifier"].split("==", 1)[0].lower().replace("_", "-") not in installed_names
    )
    python_unknown = sorted(
        item.get("Name", item.get("name", "<unknown>"))
        for item in python_items
        if not str(item.get("License", item.get("license", ""))).strip()
        or str(item.get("License", item.get("license", ""))).strip().upper()
        in {"UNKNOWN", "UNKNOWN LICENSE", "N/A"}
    )

    report = {
        "schema": "sovereignty-license-metadata-audit-v1",
        "scope": "installed-python-and-locked-npm-metadata",
        "legal_compatibility_opinion": False,
        "npm": {
            "package_count": len(npm_packages),
            "missing_license_metadata": npm_missing,
            "license_labels": sorted({
                str(meta["license"])
                for meta in npm_packages.values()
                if meta.get("license")
            }),
            "components": [
                {"name": name.removeprefix("node_modules/"),
                 "version": metadata.get("version"),
                 "license": metadata.get("license")}
                for name, metadata in sorted(npm_packages.items())
            ],
        },
        "python": {
            "installed_package_count": len(python_items),
            "unknown_license_metadata": python_unknown,
            "license_labels": sorted({
                str(item.get("License", item.get("license", "")))
                for item in python_items
                if item.get("License", item.get("license"))
            }),
            "components": [
                {"name": item.get("Name", item.get("name")),
                 "version": item.get("Version", item.get("version")),
                 "license": item.get("License", item.get("license"))}
                for item in sorted(
                    python_items,
                    key=lambda value: str(value.get("Name", value.get("name", ""))).lower()
                )
            ],
            "declared_dependencies": declared_python,
            "optional_dependencies_not_installed": optional_not_installed,
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    if npm_missing or python_unknown or not npm_packages or not python_items:
        print("FAIL: incomplete dependency license metadata; manual review required", file=sys.stderr)
        return 1
    print("PASS: dependency license metadata is present; compatibility review remains separate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
