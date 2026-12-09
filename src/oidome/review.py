"""Keep the last complete observation for each monitored scope."""

import hashlib
import json
import os
import stat
import tempfile

from oidome import diff


class StateError(ValueError):
    """Review state could not be read, locked or saved."""


def _trusted(report):
    reports = [report]
    if report.get("scope") == "all-projects":
        projects = report["projects"]
        coverage = report["coverage"]
        if any(
            type(coverage.get(key)) is not int or coverage[key] != len(projects)
            for key in ("listed", "checked")
        ) or any(
            _scope(project)[0] != "project" or "services_requested" in project
            for project in projects
        ):
            return False
        reports.extend(projects)
    return all(
        item["coverage"]["status"] == "complete"
        and item["coverage"].get("errors") == []
        and type(item["coverage"].get("errors_omitted")) is int
        and item["coverage"]["errors_omitted"] == 0
        and item.get("findings_omitted", 0) == 0
        for item in reports
    )


def _scope(report):
    if report.get("scope") == "all-projects":
        return ("all-projects",)
    if "repo" in report:
        return ("repo",)
    return ("project", report["project"], report.get("services_requested", []))


def _private(info, kind):
    return (
        info.st_uid == os.geteuid() and not info.st_mode & 0o077 and kind(info.st_mode)
    )


def _load_baseline(path, scope):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not _private(info, stat.S_ISREG):
        raise StateError("The baseline must be a private regular file.")
    if not info.st_mode & stat.S_IRUSR:
        raise StateError("Could not read the baseline report.")
    report = diff.load(path, "baseline")
    if (
        _scope(report) != scope
        or not _trusted(report)
        or not diff.TIMESTAMP.fullmatch(str(report.get("scanned_at")))
    ):
        raise StateError("The saved baseline is invalid for this scope.")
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


def run(state_dir, observe, *, repo=None, project=None, services=()):
    try:
        import fcntl
    except ImportError:
        raise StateError("Review requires POSIX file locking.") from None

    try:
        if repo is not None:
            scope = ("repo",)
            # Preserve the filename used by existing repository reviews.
            try:
                identity = os.fsencode(repo.resolve(strict=True))
            except RuntimeError:
                raise StateError("Could not resolve the repository path.") from None
        else:
            scope = (
                ("project", project, sorted(set(services)))
                if project is not None
                else ("all-projects",)
            )
            identity = json.dumps(scope).encode("utf-8")
        key = hashlib.sha256(identity).hexdigest()
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not _private(state_dir.lstat(), stat.S_ISDIR):
            raise StateError(
                "The review state directory must be private and owned by you."
            )
        baseline = state_dir / f"{scope[0]}-{key}.json"
        # Keep the lock file in place so every run locks the same inode.
        flags = os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(baseline.with_suffix(".lock"), flags, 0o600)
        try:
            if not _private(os.fstat(fd), stat.S_ISREG):
                raise StateError("The review lock must be a private regular file.")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StateError(
                    "This scope is already being reviewed. Retry later."
                ) from None

            old = _load_baseline(baseline, scope)
            report = observe()
            diff.validate(report, "current")
            if old is not None and old.get("repo") != report.get("repo"):
                raise StateError("The saved baseline names a different repository.")
            comparison = (
                diff.compare(old, report, exact_scope=True) if old is not None else None
            )
            complete = _trusted(report) and (
                comparison is None
                or (comparison["conclusive"] and not comparison["projects_only_in_old"])
            )
            if not complete:
                status = "incomplete"
                if comparison is not None:
                    comparison["conclusive"] = False
            elif comparison is None:
                status = "baseline"
            elif any(
                comparison[key]
                for key in (
                    "new_findings",
                    "resolved_findings",
                    "changed",
                    "projects_only_in_new",
                )
            ):
                status = "changed"
            else:
                status = "unchanged"
            if complete:
                _save_baseline(baseline, report)
            return {
                "status": status,
                "diff": comparison,
                "report": report if status in ("baseline", "incomplete") else None,
            }
        finally:
            os.close(fd)
    except OSError:
        raise StateError("Could not access the scope or review state.") from None
