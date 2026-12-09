"""Read the optional local CISA Known Exploited Vulnerabilities catalog."""

import json
import re
import stat
from datetime import UTC, date, datetime
from pathlib import Path

FILENAME = "cisa-kev.json"
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
SIZE_LIMIT = 32 * 1024 * 1024


def _valid_day(value):
    if not isinstance(value, str):
        return False
    try:
        return date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def load(folder, max_age, errors):
    """Return the CVE-to-date index (None if unusable) and coverage details."""
    path = Path(folder) / FILENAME
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError
        with path.open("rb") as source:
            raw = source.read(SIZE_LIMIT + 1)
        if len(raw) > SIZE_LIMIT:
            raise ValueError
        catalog = json.loads(raw)
        if not isinstance(catalog, dict):
            raise ValueError
        released = catalog.get("dateReleased")
        entries = catalog.get("vulnerabilities")
        if not isinstance(entries, list) or not isinstance(released, str):
            raise ValueError
        if not _valid_day(released[:10]) or released[10:11] not in ("", "T"):
            raise ValueError
        released_day = datetime.fromisoformat(released).date()
    except (FileNotFoundError, NotADirectoryError):
        return None, {"note": "No KEV catalog was supplied. Exploitation is unknown."}
    except (OSError, ValueError, RecursionError):
        errors.append(
            {
                "resource": FILENAME,
                "reason": "The KEV catalog is unreadable or invalid.",
            }
        )
        return None, {}

    index = {}
    problems = []
    for i, entry in enumerate(entries):
        cve = entry.get("cveID") if isinstance(entry, dict) else None
        if not isinstance(cve, str) or not CVE.fullmatch(cve):
            problems.append(f"Entry {i} has an invalid cveID.")
        elif not _valid_day(entry.get("dateAdded")):
            problems.append(f"Entry {i} has an invalid dateAdded.")
        else:
            added = entry["dateAdded"]
            index[cve] = min(added, index.get(cve, added))
    age = (datetime.now(UTC).date() - released_day).days
    if age > max_age:
        problems.append(
            f"The KEV catalog is {age} days old. Refresh it and scan again."
        )
    errors.extend({"resource": FILENAME, "reason": reason} for reason in problems)
    return None if problems else index, {"released": released_day.isoformat()}


def exploitation(ids, malicious, index):
    if index is None:
        return {"status": "unknown"}
    dates = [index[item] for item in ids if item in index]
    if dates:
        return {"status": "known", "kev_date_added": min(dates)}
    if malicious and not any(CVE.fullmatch(item) for item in ids):
        return {"status": "not_applicable"}
    return {"status": "not_listed"}
