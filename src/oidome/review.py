"""Keep the last complete dependency scan for a local repository."""

import hashlib
import json
import os
import stat
import tempfile

from oidome import diff, scanner


class StateError(ValueError):
    """Review state could not be read, locked or saved."""


def _trusted(report):
    coverage = report["coverage"]
    return (
        coverage["status"] == "complete"
        and coverage.get("errors") == []
        and coverage.get("errors_omitted") == 0
        and report["findings_omitted"] == 0
    )


def _load_baseline(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise StateError("The baseline must be a private regular file.")
    report = diff.load(path, "baseline")
    if (
        "repo" not in report
        or report.get("scope") == "all-projects"
        or not _trusted(report)
        or not diff.TIMESTAMP.fullmatch(str(report.get("scanned_at")))
    ):
        raise StateError("The saved baseline is invalid.")
    return report


def _save_baseline(path, report):
    data = json.dumps(report).encode("utf-8")
    if len(data) > diff.MAX_BYTES:
        raise StateError("The new baseline is too large to save.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as saved:
        temporary = saved.name
        try:
            saved.write(data)
            saved.flush()
            os.fsync(saved.fileno())
            saved.close()
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


def run(repo, advisory_data, state_dir, **scan_options):
    try:
        import fcntl
    except ImportError:
        raise StateError("Review requires POSIX file locking.") from None

    try:
        repo = repo.resolve(strict=True)
        key = hashlib.sha256(os.fsencode(repo)).hexdigest()
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        baseline = state_dir / f"repo-{key}.json"
        # Keep the lock file in place so every run locks the same inode.
        flags = os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW
        fd = os.open(baseline.with_suffix(".lock"), flags | os.O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StateError("The review lock must be a regular file.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StateError(
                    "This scope is already being reviewed. Retry later."
                ) from None

            old = _load_baseline(baseline)
            report = scanner.scan_repo(repo, advisory_data, **scan_options)
            diff.validate(report, "current")
            if old is not None and old["repo"] != report["repo"]:
                raise StateError("The saved baseline names a different repository.")
            comparison = diff.compare(old, report) if old is not None else None
            if not _trusted(report):
                status = "incomplete"
            elif comparison is None:
                status = "baseline"
            elif any(
                comparison[key]
                for key in (
                    "new_findings",
                    "resolved_findings",
                    "changed",
                    "not_verified",
                )
            ):
                status = "changed"
            else:
                status = "unchanged"
            if status != "incomplete":
                _save_baseline(baseline, report)
            return {
                "status": status,
                "diff": comparison,
                "report": report if status in ("baseline", "incomplete") else None,
            }
        finally:
            os.close(fd)
    except OSError:
        raise StateError("Could not access the repository or review state.") from None
