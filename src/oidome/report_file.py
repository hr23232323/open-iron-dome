"""Write complete, owner-only reports without exposing a partial replacement."""

import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path


def save_scan_report(path, report):
    """Save a scan to the regular file selected by --json-file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(mode) or not os.access(path, os.W_OK):
            raise PermissionError("Expected a writable regular report file.")

    with private_report(path) as saved:
        json.dump(report, saved, indent=1)


@contextmanager
def private_report(path):
    """Yield a text stream and replace the destination only after a successful write."""
    # A temp file beside the destination is owner-only and on the same filesystem.
    temporary = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    )
    try:
        with temporary as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary.name, path)
    finally:
        Path(temporary.name).unlink(missing_ok=True)
