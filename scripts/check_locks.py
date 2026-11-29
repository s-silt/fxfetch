"""Verify version consistency across all requirements*.lock files and pyproject.toml."""

from __future__ import annotations

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK_FILES = (
    ROOT / "requirements.lock",
    ROOT / "deploy/docker/requirements-runtime.lock",
    ROOT / "deploy/android-docker/requirements-browser.lock",
    ROOT / "deploy/android-docker/requirements-analysis.lock",
    ROOT / "deploy/android-docker/requirements-acceptance.lock",
)
PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)==([^\s;#]+)")


def parse_lock(path: pathlib.Path) -> dict[str, str]:
    packages: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = PIN_RE.match(line)
        if not match:
            continue
        name = match.group(1).lower().replace("_", "-")
        version = match.group(2)
        if name in packages and packages[name] != version:
            raise ValueError(f"Conflicting pins for {name} in {path.name}")
        packages[name] = version
    return packages


def parse_exact_pyproject_pins(pyproject: pathlib.Path) -> dict[str, str]:
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = list(data.get("project", {}).get("dependencies", []))
    for group in data.get("project", {}).get("optional-dependencies", {}).values():
        deps.extend(group)
    pins: dict[str, str] = {}
    for dep in deps:
        match = PIN_RE.match(dep)
        if match:
            pins[match.group(1).lower().replace("_", "-")] = match.group(2)
    return pins


def main() -> int:
    errors: list[str] = []
    seen: dict[str, dict[str, str]] = {}
    for lock_path in LOCK_FILES:
        if not lock_path.is_file():
            errors.append(f"Missing lockfile: {lock_path.relative_to(ROOT)}")
            continue
        rel = str(lock_path.relative_to(ROOT))
        try:
            packages = parse_lock(lock_path)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        for pkg, version in packages.items():
            seen.setdefault(pkg, {})[rel] = version

    for pkg, versions in sorted(seen.items()):
        unique = set(versions.values())
        if len(unique) > 1:
            details = ", ".join(f"{path}={ver}" for path, ver in sorted(versions.items()))
            errors.append(f"Version drift for {pkg}: {details}")

    exact_pins = parse_exact_pyproject_pins(ROOT / "pyproject.toml")
    for pkg, expected in sorted(exact_pins.items()):
        if "requirements.lock" not in seen.get(pkg, {}):
            errors.append(f"Missing exact pin for {pkg} in requirements.lock")
        for rel, actual in sorted(seen.get(pkg, {}).items()):
            if actual != expected:
                errors.append(
                    f"pyproject.toml pin mismatch for {pkg}: expected {expected}, got {actual} in {rel}"
                )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: {len(LOCK_FILES)} lockfiles consistent across {len(seen)} unique packages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
