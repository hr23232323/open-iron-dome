"""Read an explicitly selected, bounded local evidence file."""

import json
import os
import stat


def read_bytes(path, limit):
    def open_regular(name, flags):
        return os.open(
            name, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        )

    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("Expected a bounded regular file.")
        with open(path, "rb", opener=open_regular) as stream:
            info = os.fstat(stream.fileno())
            if not os.path.samestat(before, info) or info.st_size > limit:
                raise ValueError("Expected a bounded regular file.")
            raw = stream.read(limit + 1)
    except OSError:
        raise ValueError("Could not read a regular file.") from None
    if len(raw) > limit:
        raise ValueError("File exceeded the byte limit.")
    return raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid(value):
    raise ValueError


def parse_json(raw):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_constant=_invalid,
        )
    except (ValueError, RecursionError):
        raise ValueError("Invalid JSON evidence.") from None


def load_json(path, limit):
    return parse_json(read_bytes(path, limit))
