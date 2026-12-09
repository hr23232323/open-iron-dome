"""Read exact dependency versions from a repository's lockfiles.

Nothing here runs a package manager or touches the network. A lockfile is
attacker-controlled text, so every name and version is checked before use.
"""

import json
import os
import re
import tomllib
from collections import Counter
from pathlib import Path

# Folders that hold installed or generated code, not the project's own lockfiles.
SKIP_DIRS = frozenset({"node_modules", "venv", "site-packages", "__pycache__"})
SIZE_LIMIT = 50 * 1024 * 1024
LOCKFILE_LIMIT = 200
PARENT_LIMIT = 5
UNSAFE_PATH = re.compile(r"[^A-Za-z0-9._/@+-]")
NPM_NAME = re.compile(r"(?:@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+")
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
PYPI_INDEX = re.compile(r"(?ai:https://pypi\.org)(?::443)?/simple/?")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]{0,99}")
PINNED = re.compile(
    r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)"
    r"\s*(?:;.*)?"
)
INCLUDE = re.compile(r"(?:-r|--requirement)(?:\s*=\s*|\s*)(\S+)")
# What is said about entries that were seen and not checked.
NOT_CHECKED = {
    "invalid": "{} entries have a name or version that could not be read.",
    "unpinned": "{} requirements are not pinned to an exact version, "
    "so they were not checked.",
    "included": "{} lines include another file, which was not read.",
    "unverified_index": "{} entries have an unverified PyPI index and were skipped.",
}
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
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
NPM_RELEASE = re.compile(
    r"npm@(7|8|9|10|11|12)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
)
NODE_LOCKS = (*NPM_LOCKS, "pnpm-lock.yaml", "yarn.lock", "bun.lock")
PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")


class Unreadable(Exception):
    """A lockfile that could not be read as what its name says it is."""


def pypi_name(name):
    """Normalize a Python package name the way the package index does."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _installed(packages, key, name):
    """Find the copy of a package that the package at key loads, as Node does."""
    while True:
        found = f"{key}/node_modules/{name}" if key else f"node_modules/{name}"
        if found in packages or not key:
            return found if found in packages else None
        key = key.rpartition("/node_modules/")[0]


def _npm(data):
    """Yield (name, version, direct, dev, required by) from an npm lockfile.

    Yields None for an entry that is not from a registry.
    """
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
    # Which installed packages ask for each installed copy.
    required_by = {}
    for key, entry in packages.items():
        if "node_modules/" not in key or not isinstance(entry, dict):
            continue
        parent = entry.get("name", key.rsplit("node_modules/", 1)[1])
        for group in ("dependencies", "optionalDependencies"):
            for name in entry[group] if isinstance(entry.get(group), dict) else ():
                found = _installed(packages, key, name)
                required_by.setdefault(found, set()).add(parent)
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
        # The root's own node_modules, or a workspace member's.
        top_level = key.count("node_modules/") == 1
        yield (
            name,
            entry.get("version"),
            top_level and folder in asked,
            entry.get("dev") is True,
            required_by.get(key, set()),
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
    asked, required_by = set(), {}
    for package in packages:
        source = package.get("source") if isinstance(package, dict) else None
        needs = package.get("dependencies") if isinstance(package, dict) else None
        needs = needs if isinstance(needs, list) else []
        # The project itself and its workspace members are local sources.
        if isinstance(source, dict) and source.keys() & {"editable", "virtual"}:
            groups = [needs]
            for name in ("optional-dependencies", "dev-dependencies"):
                if isinstance(package.get(name), dict):
                    groups.extend(package[name].values())
            for group in groups:
                if isinstance(group, list):
                    asked.update(_names(group))
        elif isinstance(package, dict) and isinstance(package.get("name"), str):
            for name in _names(needs):
                required_by.setdefault(name, set()).add(pypi_name(package["name"]))
    for package in packages:
        if not isinstance(package, dict):
            raise Unreadable("A package entry is not a table.")
        source = package.get("source")
        if isinstance(source, dict) and source.keys() & {"editable", "virtual"}:
            continue
        if not isinstance(source, dict) or "registry" not in source:
            yield None
            continue
        registry = source["registry"]
        if not isinstance(registry, str) or not PYPI_INDEX.fullmatch(registry):
            yield "unverified_index"
            continue
        name = package.get("name")
        known = pypi_name(name) if isinstance(name, str) else None
        yield (
            name,
            package.get("version"),
            known in asked,
            None,
            required_by.get(known, set()),
        )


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
        yield package.get("name"), package.get("version"), None, None, set()


def _requirements(text):
    """Yield pinned requirements, and "unpinned" for lines with no exact version."""
    for line in text.replace("\\\n", " ").splitlines():
        line = line.split(" #")[0].split("--hash")[0].strip()
        if not line or line.startswith("#"):
            continue
        include = INCLUDE.fullmatch(line)
        if include:
            # A file named requirements*.txt is read on its own. Others are not.
            if not _is_requirements(include.group(1).rsplit("/", 1)[-1]):
                yield "included"
            continue
        if line.startswith("-") and not line.startswith(("-e", "--editable")):
            continue  # an option such as --index-url
        match = PINNED.fullmatch(line)
        if match:
            yield match.group(1), match.group(2), True, None, set()
        else:
            yield "unpinned"


def _text(path):
    """Read a file as text, refusing anything that is not a plain file.

    A repository can hold a link to a file elsewhere, or a pipe that never ends.
    """
    try:
        if path.is_symlink() or not path.is_file():
            raise Unreadable("This is not a regular file, so it was not read.")
        if path.stat().st_size > SIZE_LIMIT:
            raise Unreadable("The file is too large to read.")
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise Unreadable("The file could not be parsed.") from exc


def _data(path):
    """Parse a JSON file, or a TOML file under any other name."""
    text = _text(path)
    try:
        data = json.loads(text) if path.suffix == ".json" else tomllib.loads(text)
    except (ValueError, RecursionError) as exc:
        raise Unreadable("The file could not be parsed.") from exc
    if not isinstance(data, dict):
        raise Unreadable("The file could not be parsed.")
    return data


def _read(path, name):
    if name in NPM_LOCKS:
        return "npm", _npm(_data(path))
    if name in ("uv.lock", "poetry.lock"):
        return "PyPI", (_uv if name == "uv.lock" else _poetry)(_data(path))
    return "PyPI", _requirements(_text(path))


def _is_requirements(name):
    return name.startswith("requirements") and name.endswith(".txt")


def _tool(data, name):
    """Return the [tool.NAME] table of a pyproject.toml, or an empty one."""
    tool = data.get("tool")
    table = tool.get(name) if isinstance(tool, dict) else None
    return table if isinstance(table, dict) else {}


def _declares_dependencies(path, name):
    """Say whether a manifest asks for any dependency, or None if it is unreadable."""
    try:
        data = _data(path)
    except Unreadable:
        return None
    if name == "package.json":
        groups = ("dependencies", "devDependencies", "optionalDependencies")
        return any(data.get(key) for key in groups)
    project = data.get("project")
    return bool(
        (isinstance(project, dict) and project.get("dependencies"))
        or _tool(data, "poetry").get("dependencies")
    )


def _lists_members(folder, kind):
    """Say whether this folder's manifest shares its lockfile with folders below."""
    try:
        if kind == "node":
            if (folder / "pnpm-workspace.yaml").exists():
                return True
            return bool(_data(folder / "package.json").get("workspaces"))
        return "workspace" in _tool(_data(folder / "pyproject.toml"), "uv")
    except Unreadable:
        return False


def _select_npm_lock(folder, has_package_lock):
    """Choose the effective lockfile when shrinkwrap is present."""
    try:
        manager = _data(folder / "package.json").get("packageManager")
    except Unreadable:
        manager = None
    release = NPM_RELEASE.fullmatch(manager) if isinstance(manager, str) else None
    if release is None:
        raise Unreadable(
            "Cannot determine the effective npm lockfile with npm-shrinkwrap.json "
            "present. An exact npm 7–12 release in package.json's packageManager "
            "field is needed."
        )
    if release[1] != "12":
        return "npm-shrinkwrap.json"
    if has_package_lock:
        return "package-lock.json"
    raise Unreadable(
        "npm 12 ignores npm-shrinkwrap.json and package-lock.json is missing."
    )


def _add_lockfile(path, name, relative, packages):
    """Add one lockfile's packages. Return (what was read, what was not checked)."""
    ecosystem, entries = _read(path, name)
    pattern = NPM_NAME if ecosystem == "npm" else PYPI_NAME
    counts = Counter()
    for entry in entries:
        if entry is None:
            counts["not_from_a_registry"] += 1
            continue
        if isinstance(entry, str):
            counts[entry] += 1
            continue
        package, version, direct, dev, required_by = entry
        if (
            not isinstance(package, str)
            or not isinstance(version, str)
            or not pattern.fullmatch(package)
            or not VERSION.fullmatch(version)
            or len(package) > 214
        ):
            counts["invalid"] += 1
            continue
        if ecosystem == "PyPI":
            package = pypi_name(package)
        counts["packages"] += 1
        seen = packages.setdefault(
            (relative, ecosystem, package, version),
            {
                "ecosystem": ecosystem,
                "name": package,
                "version": version,
                "lockfile": relative,
                "direct": direct,
                "dev": dev,
                "required_by": [],
            },
        )
        # The same version can be installed in several places.
        parents = {
            name
            for name in required_by
            if isinstance(name, str) and pattern.fullmatch(name) and len(name) <= 214
        }
        seen["required_by"] = sorted(parents | set(seen["required_by"]))[:PARENT_LIMIT]
        if direct:
            seen["direct"] = True
        if dev is False:
            seen["dev"] = False
    lockfile = {
        "path": relative,
        "ecosystem": ecosystem,
        "packages": counts["packages"],
        "not_from_a_registry": counts["not_from_a_registry"],
    }
    errors = [
        {"resource": relative, "reason": reason.format(counts[kind])}
        for kind, reason in NOT_CHECKED.items()
        if counts[kind]
    ]
    return lockfile, errors


def collect(root):
    """Return (packages, lockfiles, errors) for the repository at root.

    packages: one dict per distinct package version in each lockfile.
    lockfiles: what was read from each lockfile.
    errors: everything that means some dependencies were not checked.
    """
    root = Path(root)
    packages, lockfiles, errors = {}, [], []
    locked = {"node": set(), "python": set()}
    manifests, unreadable = [], []

    def clean(path):
        # The path goes into finding IDs and onto the terminal.
        return UNSAFE_PATH.sub("?", path.relative_to(root).as_posix())

    for folder, subfolders, files in os.walk(root, onerror=unreadable.append):
        # A directory at a lockfile path is unreadable as a lockfile, but may
        # contain projects of its own.
        files.extend(name for name in subfolders if name in NPM_LOCKS)
        # Hidden folders hold tooling, such as editor settings and git worktrees.
        subfolders[:] = sorted(
            name
            for name in subfolders
            if name not in SKIP_DIRS and not name.startswith(".")
        )
        here = Path(folder)
        npm_lock = "package-lock.json"
        if "npm-shrinkwrap.json" in files:
            try:
                npm_lock = _select_npm_lock(here, "package-lock.json" in files)
            except Unreadable as exc:
                npm_lock = None
                errors.append(
                    {
                        "resource": clean(here / "npm-shrinkwrap.json"),
                        "reason": str(exc),
                    }
                )
        for name in sorted(files):
            relative = clean(here / name)
            if name in NODE_LOCKS:
                locked["node"].add(here)
            if name in PYTHON_LOCKS or _is_requirements(name):
                locked["python"].add(here)
            if name in ("package.json", "pyproject.toml"):
                manifests.append((here, name, relative))
            if name in UNSUPPORTED:
                reason = "This lockfile format is not supported yet."
                errors.append({"resource": relative, "reason": reason})
                continue
            if name in NPM_LOCKS and name != npm_lock:
                continue
            supported = (*NPM_LOCKS, "uv.lock", "poetry.lock")
            if name not in supported and not _is_requirements(name):
                continue
            if len(lockfiles) >= LOCKFILE_LIMIT:
                reason = "Too many lockfiles to read."
                errors.append({"resource": relative, "reason": reason})
                continue
            try:
                lockfile, not_checked = _add_lockfile(
                    here / name, name, relative, packages
                )
            except Unreadable as exc:
                errors.append({"resource": relative, "reason": str(exc)})
                continue
            lockfiles.append(lockfile)
            errors.extend(not_checked)
    for error in unreadable:
        reason = "This folder could not be read."
        errors.append({"resource": clean(Path(error.filename)), "reason": reason})
    for here, name, relative in manifests:
        kind = "node" if name == "package.json" else "python"
        # A lockfile covers its own folder, and folders below it only when its
        # manifest lists them as members.
        covered = here in locked[kind] or any(
            above in locked[kind] and _lists_members(above, kind)
            for above in here.parents
        )
        if not covered and _declares_dependencies(here / name, name) is not False:
            errors.append(
                {
                    "resource": relative,
                    "reason": "No lockfile was found for this manifest, so its "
                    "dependencies were not checked.",
                }
            )
    return list(packages.values()), lockfiles, errors
