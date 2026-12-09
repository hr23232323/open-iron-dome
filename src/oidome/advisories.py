"""Match exact package versions against advisory records in the OSV format.

Records come from a local folder or zip file. Nothing here touches the network.
Advisory text is written by third parties, so it is cleaned before it is reported.
"""

import json
import re
import zipfile
from pathlib import Path

from oidome import kev
from oidome.deps import VERSION, pypi_name

VULNERABLE_RULE = "repo.deps.known-vulnerability"
MALICIOUS_RULE = "repo.deps.malicious-package"
RULES = (MALICIOUS_RULE, VULNERABLE_RULE)
ECOSYSTEMS = ("npm", "PyPI")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,79}")
SUMMARY_LIMIT = 200
RECORD_SIZE_LIMIT = 5 * 1024 * 1024
# Advisories sometimes write a bound as "13.0", so minor and patch may be left out.
SEMVER = re.compile(
    r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?"
)
PEP440 = re.compile(
    r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:(?:-(\d+))|(?:[-_.]?(?:post|rev|r)[-_.]?(\d*)))?"
    r"(?:[-_.]?dev[-_.]?(\d*))?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?",
    re.IGNORECASE,
)
PRE_ORDER = {"a": 0, "alpha": 0, "b": 1, "beta": 1}
# How the advisory databases word severity, mapped to OIDome's levels.
SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}
SEVERITY_ORDER = ("high", "medium", "low")


def semver_key(version):
    """Return a sort key for a SemVer 2.0.0 version, or None if it is not one."""
    match = SEMVER.fullmatch(version)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    minor, patch = minor or 0, patch or 0
    if pre is None:
        # A release sorts after every pre-release of the same version.
        return (int(major), int(minor), int(patch), 1, ())
    parts = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in pre.split(".")
    )
    return (int(major), int(minor), int(patch), 0, parts)


def pep440_key(version):
    """Return a sort key for a Python version (PEP 440), or None if it is not one."""
    match = PEP440.fullmatch(version.strip())
    if not match:
        return None
    epoch, release, pre_kind, pre_number, post_dash, post_number, dev = match.groups()
    numbers = [int(part) for part in release.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()  # 1.0 and 1.0.0 are the same version
    has_post = post_dash is not None or post_number is not None
    if pre_kind:
        pre = (PRE_ORDER.get(pre_kind.lower(), 2), int(pre_number or 0))
    elif dev is not None and not has_post:
        pre = (-1, 0)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (3, 0)  # a final release
    post = int(post_dash or post_number or 0) if has_post else -1
    dev_key = int(dev or 0) if dev is not None else float("inf")
    return (int(epoch or 0), tuple(numbers), pre, post, dev_key)


def sort_key(ecosystem, version):
    """Return a sort key, or None for text that is not a plain, short version."""
    if not VERSION.fullmatch(version):
        return None
    return semver_key(version) if ecosystem == "npm" else pep440_key(version)


def _in_range(ecosystem, version_key, events):
    """Apply one OSV range: introduced turns it on, fixed and last_affected off."""
    points = []
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        ((kind, value),) = event.items()
        if kind == "limit":
            continue
        if kind not in ("introduced", "fixed", "last_affected"):
            return None
        if not isinstance(value, str):
            return None
        key = () if value == "0" else sort_key(ecosystem, value)
        if key is None:
            return None
        points.append((key, kind))
    affected = False
    # "0" became the empty key, which sorts before every real version.
    for key, kind in sorted(points):
        if kind == "introduced":
            if key == () or version_key >= key:
                affected = True
        elif kind == "fixed" and version_key >= key:
            affected = False
        elif kind == "last_affected" and version_key > key:
            affected = False
    return affected


def affects(record, ecosystem, name, version):
    """Say whether a record covers this package version.

    Returns (True, fixed versions), (False, []) or (None, []) when the record
    could not be evaluated.
    """
    version_key = sort_key(ecosystem, version)
    hit, unknown, fixed = False, False, set()
    for entry in record.get("affected", []):
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem") != ecosystem:
            continue
        listed = package.get("name")
        if not isinstance(listed, str):
            continue
        if (pypi_name(listed) if ecosystem == "PyPI" else listed) != name:
            continue
        versions = entry.get("versions", [])
        if not isinstance(versions, list):
            versions = []
        # A database may spell a version differently from the lockfile (1.0, 1.0.0).
        entry_hit = version in versions or (
            ecosystem == "PyPI"
            and version_key is not None
            and any(
                isinstance(listed, str) and sort_key(ecosystem, listed) == version_key
                for listed in versions
            )
        )
        ranges = entry.get("ranges", [])
        for item in ranges if isinstance(ranges, list) else []:
            if not isinstance(item, dict) or item.get("type") == "GIT":
                continue
            events = item.get("events")
            result = (
                _in_range(ecosystem, version_key, events)
                if version_key is not None and isinstance(events, list)
                else None
            )
            if result is None:
                unknown = True
            elif result:
                entry_hit = True
                # Only this range's fix applies. Another range is another release line.
                for event in events:
                    value = event.get("fixed")
                    if value and sort_key(ecosystem, value) > version_key:
                        fixed.add(value)
        hit = hit or entry_hit
    if hit:
        return True, sorted(fixed, key=lambda value: sort_key(ecosystem, value))
    return (None if unknown else False), []


def _zipped(path):
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.filename.endswith(".json"):
                small = info.file_size <= RECORD_SIZE_LIMIT
                yield archive.read(info) if small else None


def _records(path, ecosystems):
    """Yield the bytes of each JSON record in a zip file, or in a folder.

    A record too large to read is yielded as None, so it is counted and not
    silently dropped. A folder may hold loose records and zip files. A zip
    named after an ecosystem, such as npm.zip, is skipped when nothing from it
    is installed.
    """
    path = Path(path)
    if not path.is_dir():
        yield from _zipped(path)
        return
    for file in sorted(path.rglob("*.json")):
        if file.name == kev.FILENAME:
            continue
        small = file.stat().st_size <= RECORD_SIZE_LIMIT
        yield file.read_bytes() if small else None
    for file in sorted(path.glob("*.zip")):
        if file.stem not in ECOSYSTEMS or file.stem in ecosystems:
            yield from _zipped(file)


def load(path, wanted):
    """Read the records that mention a wanted (ecosystem, name) pair.

    Returns (records, total read, unreadable count, newest modified time,
    the newest modified time for each ecosystem the data covers).
    """
    records, total, unreadable, newest, covered = [], 0, 0, "", {}
    for raw in _records(path, {ecosystem for ecosystem, _ in wanted}):
        total += 1
        try:
            record = json.loads(raw) if raw is not None else None
        except (ValueError, RecursionError):
            record = None
        record_id = record.get("id") if isinstance(record, dict) else None
        # A record whose ID cannot be reported safely cannot become a finding.
        if not isinstance(record_id, str) or not ADVISORY_ID.fullmatch(record_id):
            unreadable += 1
            continue
        modified = record.get("modified")
        if not isinstance(modified, str) or not re.fullmatch(
            r"[0-9T:.Z+-]{10,40}", modified
        ):
            modified = ""
        newest = max(newest, modified)
        affected = record.get("affected")
        if not isinstance(affected, list):
            continue
        usable = not record.get("withdrawn")
        kept = False
        for entry in affected:
            package = entry.get("package") if isinstance(entry, dict) else None
            if not isinstance(package, dict):
                continue
            ecosystem, name = package.get("ecosystem"), package.get("name")
            if ecosystem in ECOSYSTEMS:
                covered[ecosystem] = max(covered.get(ecosystem, ""), modified)
            if isinstance(name, str) and ecosystem == "PyPI":
                name = pypi_name(name)
            if usable and not kept and (ecosystem, name) in wanted:
                records.append(record)
                kept = True
    return records, total, unreadable, newest or None, covered


def _clean(text):
    """Make third-party text safe to print: one line, printable, bounded."""
    if not isinstance(text, str):
        return None
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text[:SUMMARY_LIMIT] or None


def _ids(record):
    aliases = record.get("aliases", [])
    return {record["id"]} | {
        alias
        for alias in (aliases if isinstance(aliases, list) else [])
        if isinstance(alias, str) and ADVISORY_ID.fullmatch(alias)
    }


def _severity(record):
    specific = record.get("database_specific")
    label = specific.get("severity") if isinstance(specific, dict) else None
    return SEVERITY.get(label.upper()) if isinstance(label, str) else None


def _name_for(ids):
    """Pick the most widely known ID, so the finding keeps one name over time."""
    for prefix in ("MAL-", "CVE-", "GHSA-"):
        chosen = sorted(item for item in ids if item.startswith(prefix))
        if chosen:
            return chosen[0]
    return min(ids)


def match(packages, records, kev_index=None):
    """Return (findings, records that could not be evaluated).

    Databases republish each other's advisories under their own IDs. Records that
    name each other as aliases become one finding.
    """
    by_package = {}
    for record in records:
        for entry in record.get("affected", []):
            package = entry.get("package") if isinstance(entry, dict) else None
            if isinstance(package, dict) and isinstance(package.get("name"), str):
                name = package["name"]
                if package.get("ecosystem") == "PyPI":
                    name = pypi_name(name)
                by_package.setdefault((package.get("ecosystem"), name), []).append(
                    record
                )
    findings, unknown = [], set()
    for package in packages:
        ecosystem, name, version = (
            package["ecosystem"],
            package["name"],
            package["version"],
        )
        groups = []  # each: {"ids": set, "records": list, "fixed": set}
        seen = set()
        for record in by_package.get((ecosystem, name), []):
            if record["id"] in seen:
                continue
            seen.add(record["id"])
            hit, fixed = affects(record, ecosystem, name, version)
            if hit is None:
                unknown.add(record["id"])
            if not hit:
                continue
            ids = _ids(record)
            merged = {"ids": ids, "records": [record], "fixed": set(fixed)}
            for group in [group for group in groups if group["ids"] & ids]:
                groups.remove(group)
                for field in ("ids", "fixed"):
                    merged[field] |= group[field]
                merged["records"] += group["records"]
            groups.append(merged)
        resource = f"{package['lockfile']}/{ecosystem}/{name}@{version}"
        for group in groups:
            advisory = _name_for(group["ids"])
            malicious = any(item.startswith("MAL-") for item in group["ids"])
            rule = MALICIOUS_RULE if malicious else VULNERABLE_RULE
            levels = [_severity(record) for record in group["records"]]
            known = [level for level in SEVERITY_ORDER if level in levels]
            fixed = sorted(group["fixed"], key=lambda value: sort_key(ecosystem, value))
            if malicious:
                next_step = (
                    "Remove this version now. Treat every secret it could read "
                    "as exposed and rotate it."
                )
            elif fixed:
                next_step = f"Upgrade {name} to {fixed[0]} or later."
            else:
                next_step = (
                    "No fixed version is published. Check whether the project "
                    "uses the affected part, or replace the package."
                )
            findings.append(
                {
                    "id": f"{rule}:{resource}/{advisory}",
                    "rule": rule,
                    "provider": "repo",
                    "resource": resource,
                    # An advisory with no stated severity still needs a look.
                    "severity": "high" if malicious else (known or ["medium"])[0],
                    "evidence": {
                        "ecosystem": ecosystem,
                        "package": name,
                        "version": version,
                        "lockfile": package["lockfile"],
                        "direct": package["direct"],
                        "dev": package["dev"],
                        "required_by": package["required_by"],
                        "advisory": advisory,
                        "advisories": sorted(group["ids"]),
                        "exploitation": kev.exploitation(
                            group["ids"], malicious, kev_index
                        ),
                        "summary": next(
                            filter(
                                None,
                                (
                                    _clean(record.get("summary"))
                                    for record in sorted(
                                        group["records"], key=lambda r: r["id"]
                                    )
                                ),
                            ),
                            None,
                        ),
                        "fixed_in": fixed,
                    },
                    "next_step": next_step,
                }
            )
    return findings, sorted(unknown)
