"""Read exact dependency versions from a repository's lockfiles.

Nothing here runs a package manager or touches the network. A lockfile is
attacker-controlled text, so every name and version is checked before use.
"""

import json
import os
import re
import tomllib
from pathlib import Path

# Folders that hold installed or generated code, not the project's own lockfiles.
SKIP_DIRS = frozenset({"node_modules", "venv", "site-packages", "__pycache__"})
SIZE_LIMIT = 50 * 1024 * 1024
LOCKFILE_LIMIT = 200
UNSAFE_PATH = re.compile(r"[^A-Za-z0-9._/@+-]")
NPM_NAME = re.compile(r"(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+")
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,99}")
PINNED = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)"
    r"\s*(?:;.*)?"
)
# Lockfiles OIDome recognizes but cannot read yet. Naming them keeps coverage honest.
UNSUPPORTED = frozenset(
    {
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "Pipfile.lock",
        "pdm.lock",
        "Cargo.lock",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
    }
)
NODE_LOCKS = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")


class Unreadable(Exception):
    """A lockfile that could not be read as what its name says it is."""


def pypi_name(name):
    """Normalize a Python package name the way the package index does."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _npm(data):
    """Yield (name, version, direct, dev) from a package-lock.json, or None to skip."""
    if not isinstance(data, dict) or data.get("lockfileVersion") not in (2, 3):
        raise Unreadable("Only lockfileVersion 2 and 3 are supported.")
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise Unreadable("The lockfile has no packages section.")
    # The root and each workspace folder say which dependencies were asked for.
    asked = set()
    for key, entry in packages.items():
        if "node_modules/" not in key and isinstance(entry, dict):
            for group in ("dependencies", "devDependencies", "optionalDependencies"):
                if isinstance(entry.get(group), dict):
                    asked.update(entry[group])
    for key, entry in packages.items():
        if "node_modules/" not in key or not isinstance(entry, dict):
            continue
        if entry.get("link") is True:
            continue  # a link to a workspace folder, which is the project's own code
        folder = key.rsplit("node_modules/", 1)[1]
        # An aliased install keeps the real package name in "name".
        name = entry.get("name", folder)
        resolved = entry.get("resolved")
        if isinstance(resolved, str) and not resolved.startswith(("http:", "https:")):
            yield None  # from git or a local path, so no registry version to match
            continue
        top_level = key == f"node_modules/{folder}"
        yield (
            name,
            entry.get("version"),
            top_level and folder in asked,
            entry.get("dev") is True,
        )


def _names(items):
    return {
        pypi_name(item["name"])
        for item in items
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }


def _uv(data):
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise Unreadable("The lockfile has no package list.")
    asked = set()
    for package in packages:
        source = package.get("source") if isinstance(package, dict) else None
        # The project itself and its workspace members are local sources.
        if isinstance(source, dict) and source.keys() & {"editable", "virtual"}:
            groups = [package.get("dependencies", [])]
            for name in ("optional-dependencies", "dev-dependencies"):
                if isinstance(package.get(name), dict):
                    groups.extend(package[name].values())
            for group in groups:
                if isinstance(group, list):
                    asked.update(_names(group))
    for package in packages:
        if not isinstance(package, dict):
            raise Unreadable("A package entry is not a table.")
        source = package.get("source")
        if isinstance(source, dict) and source.keys() & {"editable", "virtual"}:
            continue
        if not isinstance(source, dict) or "registry" not in source:
            yield None
            continue
        name = package.get("name")
        direct = isinstance(name, str) and pypi_name(name) in asked
        yield name, package.get("version"), direct, None


def _poetry(data):
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise Unreadable("The lockfile has no package list.")
    for package in packages:
        if not isinstance(package, dict):
            raise Unreadable("A package entry is not a table.")
        source = package.get("source")
        if isinstance(source, dict) and source.get("type") in (
            "git",
            "directory",
            "file",
            "url",
        ):
            yield None
            continue
        yield package.get("name"), package.get("version"), None, None


def _requirements(text):
    """Yield pinned requirements, and "unpinned" for lines with no exact version."""
    for line in text.replace("\\\n", " ").splitlines():
        line = line.split(" #")[0].split("--hash")[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-") and not line.startswith(("-e", "--editable")):
            continue  # an option such as --index-url or -r other.txt
        match = PINNED.fullmatch(line)
        if match:
            yield match.group(1), match.group(2), True, None
        else:
            yield "unpinned"


def _read(path, name):
    if path.stat().st_size > SIZE_LIMIT:
        raise Unreadable("The file is too large to read.")
    try:
        if name == "package-lock.json":
            return "npm", _npm(json.loads(path.read_text(encoding="utf-8")))
        if name in ("uv.lock", "poetry.lock"):
            with path.open("rb") as handle:
                data = tomllib.load(handle)
            return "PyPI", (_uv if name == "uv.lock" else _poetry)(data)
        return "PyPI", _requirements(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise Unreadable("The file could not be parsed.") from exc


def _is_requirements(name):
    return name.startswith("requirements") and name.endswith(".txt")


def _declares_dependencies(path, name):
    """Say whether a manifest asks for any dependency, or None if it is unreadable."""
    try:
        if name == "package.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            groups = ("dependencies", "devDependencies", "optionalDependencies")
            return isinstance(data, dict) and any(data.get(key) for key in groups)
        with path.open("rb") as handle:
            data = tomllib.load(handle)
        project = data.get("project", {})
        poetry = data.get("tool", {}).get("poetry", {})
        return bool(
            (isinstance(project, dict) and project.get("dependencies"))
            or (isinstance(poetry, dict) and poetry.get("dependencies"))
        )
    except (OSError, UnicodeError, ValueError):
        return None


def collect(root):
    """Return (packages, lockfiles, errors) for the repository at root.

    packages: one dict per distinct package version in each lockfile.
    lockfiles: what was read from each lockfile.
    errors: everything that means some dependencies were not checked.
    """
    root = Path(root)
    packages, lockfiles, errors = {}, [], []
    locked_dirs = {"node": set(), "python": set()}
    manifests = []
    for folder, subfolders, files in os.walk(root):
        # Hidden folders hold tooling, such as editor settings and git worktrees.
        subfolders[:] = sorted(
            name
            for name in subfolders
            if name not in SKIP_DIRS and not name.startswith(".")
        )
        here = Path(folder)
        for name in sorted(files):
            # The path goes into finding IDs and onto the terminal.
            relative = UNSAFE_PATH.sub("?", (here / name).relative_to(root).as_posix())
            if name in NODE_LOCKS:
                locked_dirs["node"].add(here)
            if name in PYTHON_LOCKS or _is_requirements(name):
                locked_dirs["python"].add(here)
            if name in ("package.json", "pyproject.toml"):
                manifests.append((here, name, relative))
            if name in UNSUPPORTED:
                errors.append(
                    {
                        "resource": relative,
                        "reason": "This lockfile format is not supported yet.",
                    }
                )
                continue
            supported = ("package-lock.json", "uv.lock", "poetry.lock")
            if name not in supported and not _is_requirements(name):
                continue
            if len(lockfiles) >= LOCKFILE_LIMIT:
                errors.append(
                    {"resource": relative, "reason": "Too many lockfiles to read."}
                )
                continue
            try:
                ecosystem, entries = _read(here / name, name)
                read, skipped, unpinned, invalid = 0, 0, 0, 0
                for entry in entries:
                    if entry is None:
                        skipped += 1
                        continue
                    if entry == "unpinned":
                        unpinned += 1
                        continue
                    package, version, direct, dev = entry
                    pattern = NPM_NAME if ecosystem == "npm" else PYPI_NAME
                    if (
                        not isinstance(package, str)
                        or not isinstance(version, str)
                        or not pattern.fullmatch(package)
                        or not VERSION.fullmatch(version)
                        or len(package) > 214
                    ):
                        invalid += 1
                        continue
                    if ecosystem == "PyPI":
                        package = pypi_name(package)
                    read += 1
                    key = (relative, ecosystem, package, version)
                    seen = packages.setdefault(
                        key,
                        {
                            "ecosystem": ecosystem,
                            "name": package,
                            "version": version,
                            "lockfile": relative,
                            "direct": direct,
                            "dev": dev,
                        },
                    )
                    # The same version can be installed in several places.
                    if direct:
                        seen["direct"] = True
                    if dev is False:
                        seen["dev"] = False
            except Unreadable as exc:
                errors.append({"resource": relative, "reason": str(exc)})
                continue
            lockfiles.append(
                {
                    "path": relative,
                    "ecosystem": ecosystem,
                    "packages": read,
                    "not_from_a_registry": skipped,
                }
            )
            if invalid:
                errors.append(
                    {
                        "resource": relative,
                        "reason": f"{invalid} entries have a name or version that "
                        "could not be read.",
                    }
                )
            if unpinned:
                errors.append(
                    {
                        "resource": relative,
                        "reason": f"{unpinned} requirements are not pinned to an "
                        "exact version, so they were not checked.",
                    }
                )
    for here, name, relative in manifests:
        kind = "node" if name == "package.json" else "python"
        # A workspace member is covered by the lockfile of a folder above it.
        covered = any(folder in locked_dirs[kind] for folder in (here, *here.parents))
        if not covered and _declares_dependencies(here / name, name) is not False:
            errors.append(
                {
                    "resource": relative,
                    "reason": "No lockfile was found for this manifest, so its "
                    "dependencies were not checked.",
                }
            )
    return list(packages.values()), lockfiles, errors
