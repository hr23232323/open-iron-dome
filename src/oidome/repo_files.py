"""Find secret files in the current Git index without invoking repository code."""

import hashlib
import json
import os
import stat
import struct

from oidome.deps import UNSAFE_PATH
from oidome.diff import ID_LIMIT

RULE = "repo.secret-file"
NEXT_STEP = (
    "Remove the file from Git, commit and push the removal, add it to .gitignore and "
    "rotate the credential. Treat any credential ever pushed as leaked. This check "
    "reads the staging area, so a staged removal already counts, and Git history "
    "is not checked."
)
INDEX_LIMIT = 32 * 1024 * 1024
ENTRY_LIMIT = 100_000
PATH_LIMIT = 4096
POINTER_LIMIT = 4096
# A service account key file is about 2.3 KB. Larger JSON is not one.
KEY_SIZE_LIMIT = 8 * 1024
# Tools rewrite these all the time, and none of them holds a key.
TOOL_JSON = frozenset(
    {
        b"package.json",
        b"package-lock.json",
        b"npm-shrinkwrap.json",
        b"tsconfig.json",
        b"jsconfig.json",
        b"composer.json",
        b"deno.json",
    }
)


class Unchecked(ValueError):
    """A coverage reason safe to include in a report."""


def _open(root, path):
    """Open a regular file beneath root, refusing links in every component."""
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    parts = path.split(b"/")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("Expected a regular file.")
    return os.fdopen(fd, "rb")


def _index_entries(data):
    """Validate the whole index (including extensions) before trusting any path."""
    malformed = "Malformed Git index."
    if len(data) < 32 or data[:4] != b"DIRC":
        raise Unchecked(malformed)
    version, count = struct.unpack_from(">II", data, 4)
    if version not in (2, 3, 4):
        raise Unchecked("Unsupported Git index version.")
    if count > ENTRY_LIMIT:
        raise Unchecked("Git index exceeds the entry limit.")
    for digest in (hashlib.sha1, hashlib.sha256):
        width = digest().digest_size
        end = len(data) - width
        if digest(memoryview(data)[:end]).digest() == data[end:]:
            break
    else:
        # index.skipHash (on with feature.manyFiles) writes an all-zero SHA-1 trailer.
        digest, width = hashlib.sha1, 20
        end = len(data) - width
        if any(data[end:]):
            raise Unchecked("Git index checksum could not be verified.")

    entries = []
    pos = 12
    previous, previous_stage = b"", 0
    expanded = 0
    for _ in range(count):
        start = pos
        pos += 40 + width
        if pos + 2 > end:
            raise Unchecked(malformed)
        (mode,) = struct.unpack_from(">I", data, start + 24)
        (size,) = struct.unpack_from(">I", data, start + 36)
        if mode not in (0o100644, 0o100755, 0o120000, 0o160000):
            raise Unchecked("Unsupported Git index entry mode.")
        oid = data[pos - width : pos]
        flags = struct.unpack_from(">H", data, pos)[0]
        pos += 2
        if flags & 0x4000:
            if version == 2 or pos + 2 > end or data[pos] & ~0x60 or data[pos + 1]:
                raise Unchecked(malformed)
            pos += 2
        prefix = b""
        if version == 4:
            # OFS_DELTA-style varint: bytes to remove from the preceding path.
            remove = 0
            while pos < end:
                byte = data[pos]
                pos += 1
                remove = (remove << 7) + (byte & 127)
                if remove > len(previous):
                    raise Unchecked(malformed)
                if byte < 128:
                    break
                remove += 1
            prefix = previous[: len(previous) - remove]
        nul = data.find(b"\0", pos, min(end, pos + PATH_LIMIT + 1))
        if nul < 0:
            raise Unchecked("Malformed or oversized Git index path.")
        path = prefix + data[pos:nul]
        stage = (flags >> 12) & 3
        expanded += len(path)
        if len(path) > PATH_LIMIT or expanded > INDEX_LIMIT:
            raise Unchecked("Expanded Git index paths exceed the size limit.")
        if (
            min(len(path), 0xFFF) != flags & 0xFFF
            or any(p.lower() in (b"", b".", b"..", b".git") for p in path.split(b"/"))
            or (path, stage) <= (previous, previous_stage)
        ):
            raise Unchecked(malformed)
        previous, previous_stage = path, stage
        pos = nul + 1
        if version != 4:
            padding = (start - pos) % 8
            if pos + padding > end or any(data[pos : pos + padding]):
                raise Unchecked(malformed)
            pos += padding
        if stat.S_ISREG(mode):
            entries.append((path, oid, size))
    while pos < end:
        if pos + 8 > end:
            raise Unchecked(malformed)
        if not 65 <= data[pos] <= 90:
            # A required extension such as 'link' can supply additional entries.
            raise Unchecked("Unsupported required Git index extension.")
        size = struct.unpack_from(">I", data, pos + 4)[0]
        pos += 8 + size
    if pos != end:
        raise Unchecked(malformed)
    return entries, digest


def _json_key(root, path, oid, size, digest):
    """Say whether a small tracked JSON file is a service account key.

    The working copy stands in for the committed blob only when its Git hash
    matches the index. Values are never kept: only two facts are checked.
    """
    if size > KEY_SIZE_LIMIT or path.rsplit(b"/", 1)[-1] in TOOL_JSON:
        return False
    with _open(root, path) as file:
        body = file.read(KEY_SIZE_LIMIT + 1)

    def blob_id(content):
        return digest(f"blob {len(content)}\0".encode("ascii") + content).digest()

    if blob_id(body) != oid:
        # A checkout with eol=crlf or core.autocrlf stores LF in Git.
        body = body.replace(b"\r\n", b"\n")
        if blob_id(body) != oid:
            raise Unchecked(
                "The working copy differs from the staged file, so its contents are "
                "unknown. Unstaged changes, Git LFS and encryption filters cause this."
            )
    try:
        obj = json.loads(body)
    except (ValueError, RecursionError):  # ValueError includes JSONDecodeError
        return False
    return (
        isinstance(obj, dict)
        and obj.get("type") == "service_account"
        and "private_key" in obj
    )


def _kind(root, path, oid, size, digest):
    name = path.rsplit(b"/", 1)[-1]
    if name == b".env" or name.startswith(b".env."):
        if not name.endswith((b".example", b".sample", b".template", b".dist")):
            return "dotenv"
    elif name in (b"id_rsa", b"id_ecdsa", b"id_ed25519"):
        return "ssh-private-key"
    elif name.endswith(b".json") and _json_key(root, path, oid, size, digest):
        return "gcp-service-account-key"
    return None


def _label(path):
    original = os.fsdecode(path)
    clean = UNSAFE_PATH.sub("?", original)
    limit = ID_LIMIT - len(RULE) - 1
    if "?" in clean or len(clean) > limit:
        # '?' cannot appear in an unchanged label. Preserve distinct, stable IDs.
        suffix = "?" + hashlib.sha256(path).hexdigest()[:16]
        clean = clean[: limit - len(suffix)] + suffix
    return clean


def _git_root(root):
    """Return the nearest folder at or above root that has a .git entry."""
    for folder in (root, *root.parents):
        if os.path.lexists(folder / ".git"):
            return folder
    return None


def _pointed_git_dir(top):
    """Follow the .git file of a linked worktree or submodule to its Git folder."""
    with _open(top, b".git") as file:
        text = file.read(POINTER_LIMIT + 1)
    if not text.startswith(b"gitdir: ") or len(text) > POINTER_LIMIT:
        raise Unchecked("The .git pointer file is malformed.")
    target = text[len(b"gitdir: ") :].rstrip(b"\r\n")
    if not target or b"\n" in target or b"\0" in target:
        raise Unchecked("The .git pointer file is malformed.")
    # A relative target is relative to the folder holding the pointer.
    return (top / os.fsdecode(target)).resolve()


def collect(root):
    """Return (findings, coverage errors, whether a Git checkout was found).

    A repository subfolder is checked against the enclosing index, for the paths
    beneath it. A folder outside any Git checkout has nothing tracked to check.
    """
    root = root.resolve()
    top = _git_root(root)
    if top is None:
        return [], [], False
    below = root.relative_to(top).as_posix()
    prefix = b"" if below == "." else os.fsencode(below) + b"/"
    try:
        git_dir = top / ".git"
        if git_dir.is_symlink():
            raise Unchecked("The .git directory is a symbolic link.")
        if git_dir.is_file():
            index_root, index = _pointed_git_dir(top), b"index"
        else:
            index_root, index = top, b".git/index"
        with _open(index_root, index) as file:
            data = file.read(INDEX_LIMIT + 1)
        if len(data) > INDEX_LIMIT:
            raise Unchecked("Git index exceeds the size limit.")
        entries, digest = _index_entries(data)
    except (OSError, Unchecked) as exc:
        reason = str(exc) if isinstance(exc, Unchecked) else "Git index is unreadable."
        return [], [{"resource": ".git/index", "reason": reason}], True

    findings, errors = [], []
    last = None
    for path, oid, size in entries:
        if path == last or not path.startswith(prefix):
            continue  # Several merge stages can name the same file.
        last = path
        relative = path[len(prefix) :]
        try:
            kind = _kind(top, path, oid, size, digest)
        except Unchecked as exc:
            errors.append({"resource": _label(relative), "reason": str(exc)})
            continue
        except OSError:
            reason = "Tracked JSON file is missing or not a regular file."
            errors.append({"resource": _label(relative), "reason": reason})
            continue
        if kind:
            label = _label(relative)
            findings.append(
                {
                    "id": f"{RULE}:{label}",
                    "rule": RULE,
                    "provider": "repo",
                    "severity": "high",
                    "resource": label,
                    "evidence": {"kind": kind},
                    "next_step": NEXT_STEP,
                }
            )
    return findings, errors, True
