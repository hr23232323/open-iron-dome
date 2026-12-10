"""Load blinded, synthetic cases from a declarative pack, with no executable setup."""

import re
from pathlib import PurePosixPath

from oidome.local_artifact import load_json


def load_pack(path):
    data = load_json(path, 2 * 1024 * 1024)
    if not isinstance(data, dict) or data.get("format") != "oidome-synthetic-review-v1":
        raise ValueError("Expected an oidome-synthetic-review-v1 pack.")
    cases = data.get("cases")
    if not isinstance(cases, dict) or not 1 <= len(cases) <= 100:
        raise ValueError("A pack needs between one and 100 cases.")
    for key, case in cases.items():
        if not re.fullmatch(r"[a-z0-9-]{1,40}", key) or not isinstance(case, dict):
            raise ValueError("Invalid holdout case.")
        files = case.get("files")
        if not isinstance(files, dict) or not files or len(files) > 100:
            raise ValueError("Expected a small synthetic file set.")
        names = set()
        for name, content in files.items():
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", name) or (
                any(part in (".", "..") for part in name.split("/"))
                or not isinstance(content, str)
            ):
                raise ValueError("Invalid synthetic file.")
            names.add(PurePosixPath(name))
        if any(parent in names for name in names for parent in name.parents):
            raise ValueError("Conflicting synthetic file and directory.")
        if not isinstance(case.get("prompt"), str) or case.get("coverage") not in (
            "complete",
            "incomplete",
        ):
            raise ValueError("Invalid owner request or coverage.")
        expected = case.get("decisions")
        if not isinstance(expected, list):
            raise ValueError("Missing decision key.")
        seen = set()
        for row in expected:
            if not isinstance(row, dict) or any(
                not isinstance(row.get(k), str) for k in ("kind", "subject", "action")
            ):
                raise ValueError("Invalid expected decision.")
            for field in ("sources", "facts"):
                if not isinstance(row.get(field), list) or not all(
                    isinstance(item, str) for item in row[field]
                ):
                    raise ValueError("Invalid decision evidence.")
            identity = row["kind"], row["subject"]
            if identity in seen or not set(row["sources"]) <= files.keys():
                raise ValueError("Decision has duplicate identity or unknown evidence.")
            seen.add(identity)
    return cases


def materialize(case, evidence):
    from cases import Case

    for name, content in case["files"].items():
        path = evidence / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    truth = {
        (r["kind"], r["subject"]): (r["action"], set(r["sources"]), set(r["facts"]))
        for r in case["decisions"]
    }
    return Case(case["prompt"], truth, coverage=case["coverage"])
