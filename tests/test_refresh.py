"""The dependency skill's refresh script, run against a fake curl.

Nothing here touches the network: curl is replaced by a script that logs its
arguments and writes a small file.
"""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "skills/oidome-deps/refresh-advisories.sh"
BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
FAKE_CURL = """#!/bin/sh
echo "$@" >> "$FAKE_CURL_LOG"
[ -z "${FAKE_CURL_FAIL:-}" ] || exit 22
while [ "$#" -gt 1 ]; do
  [ "$1" != "--output" ] || echo fresh > "$2"
  shift
done
"""


@pytest.fixture
def refresh(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL)
    (bin_dir / "curl").chmod(0o755)
    log = tmp_path / "curl.log"
    log.write_text("")

    def run(*args, **settings):
        env = {
            "PATH": f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin",
            "HOME": str(tmp_path / "home"),
            "FAKE_CURL_LOG": str(log),
            **settings,
        }
        done = subprocess.run(
            ["sh", str(SCRIPT), *args], env=env, capture_output=True, text=True
        )
        return done, log.read_text().splitlines()

    return run


def test_it_downloads_each_ecosystem_once_and_then_leaves_fresh_files(
    refresh, tmp_path
):
    done, calls = refresh()
    assert done.returncode == 0
    # Each request names an ecosystem and nothing else.
    assert [call.split()[-1] for call in calls] == [
        f"{BUCKET}/npm/all.zip",
        f"{BUCKET}/PyPI/all.zip",
    ]
    folder = tmp_path / "home/.cache/oidome/advisories"
    assert sorted(path.name for path in folder.iterdir()) == ["PyPI.zip", "npm.zip"]

    done, calls = refresh()
    assert done.returncode == 0 and len(calls) == 2
    assert "left alone" in done.stdout


def test_the_folder_ecosystems_and_age_can_be_set(refresh, tmp_path):
    folder = tmp_path / "data"
    done, calls = refresh("PyPI", OIDOME_ADVISORIES=str(folder))
    assert [path.name for path in folder.iterdir()] == ["PyPI.zip"]
    # Zero hours means every run downloads again.
    done, calls = refresh(
        "PyPI", OIDOME_ADVISORIES=str(folder), OIDOME_REFRESH_HOURS="0"
    )
    assert done.returncode == 0 and len(calls) == 2


def test_a_failed_download_keeps_the_old_copy(refresh, tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "npm.zip").write_text("old")
    done, calls = refresh(
        "npm",
        OIDOME_ADVISORIES=str(folder),
        OIDOME_REFRESH_HOURS="0",
        FAKE_CURL_FAIL="1",
    )
    assert done.returncode == 1 and "download failed" in done.stderr
    assert (folder / "npm.zip").read_text() == "old"
    assert [path.name for path in folder.iterdir()] == ["npm.zip"]


@pytest.mark.parametrize(
    ("args", "settings"),
    [(("crates.io",), {}), (("npm", "../x"), {}), ((), {"OIDOME_REFRESH_HOURS": "1d"})],
)
def test_bad_input_is_refused_before_anything_is_downloaded(refresh, args, settings):
    done, calls = refresh(*args, **settings)
    assert done.returncode == 2 and calls == []
