"""Compare image package coordinates with the selected checkout's lockfiles."""

from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote

from oidome import deps

# These Syft package types designate the supported lockfile ecosystems.
TYPES = {"npm": "npm", "python": "PyPI"}
PURL_TYPES = {"npm": "npm", "pypi": "PyPI"}
PINS_PER_ROW = 12


def _identity(package):
    """Return an ecosystem and normalized name, or a reason to skip this row."""
    kind = package.get("type")
    raw_purl = package.get("purl")
    ecosystem = TYPES.get(kind) if isinstance(kind, str) else None
    if raw_purl is not None and raw_purl != "":
        if not isinstance(raw_purl, str) or not raw_purl.startswith("pkg:"):
            return None, "invalid_identity"
        purl_type, sep, rest = raw_purl[4:].partition("/")
        if not sep or not purl_type or not rest:
            return None, "invalid_identity"
        purl_ecosystem = PURL_TYPES.get(purl_type)
        if kind is not None and ecosystem != purl_ecosystem:
            return None, "invalid_identity"
        ecosystem = purl_ecosystem
        if ecosystem:
            # Qualified sources may be private registries, and subpaths may
            # identify only a fragment. Neither is an unqualified lockfile pin.
            if "?" in rest or "#" in rest:
                return None, "qualified_source"
            purl_name, at, version = rest.rpartition("@")
            if not at or unquote(version) != package["version"]:
                return None, "invalid_identity"
            purl_name = unquote(purl_name)
            if ecosystem == "PyPI":
                purl_name = deps.pypi_name(purl_name)
        else:
            return None, "outside_ecosystems"
    elif not ecosystem:
        if isinstance(kind, str) and kind:
            return None, "outside_ecosystems"
        return None, "invalid_identity"

    name = package["name"]
    pattern = deps.PYPI_NAME if ecosystem == "PyPI" else deps.NPM_NAME
    if not pattern.fullmatch(name) or not deps.VERSION.fullmatch(package["version"]):
        return None, "invalid_identity"
    if ecosystem == "PyPI":
        name = deps.pypi_name(name)
    if raw_purl and purl_name != name:
        return None, "invalid_identity"
    return (ecosystem, name), None


def image_packages(data, kind):
    """Use the original typed rows after the deployment reader validates the digest."""
    packages = set()
    skipped = {"invalid_identity": 0, "qualified_source": 0, "outside_ecosystems": 0}
    for row in data["artifacts" if kind == "sbom" else "matches"]:
        package = row if kind == "sbom" else row["artifact"]
        identity, reason = _identity(package)
        if reason:
            skipped[reason] += 1
            continue
        advisory = "" if kind == "sbom" else row["vulnerability"]["id"]
        packages.add((*identity, package["version"], advisory))
    return packages, skipped


def compare(repo, sources, targets, limit):
    gaps = set()
    try:
        if repo.is_symlink() or not repo.is_dir():
            raise ValueError
        pins, files, errors = deps.collect(repo)
    except (OSError, TypeError, ValueError, RecursionError):
        # Surface uncertainty even on a malformed nested lockfile. Exception
        # text and paths can contain attacker-controlled repository data.
        pins, files, errors = [], [], []
        gaps.add("Repository lockfile inventory could not be read.")
    if not files:
        gaps.add("No supported repository lockfile was read.")
    if errors or any(item["not_from_a_registry"] for item in files):
        gaps.add("Some repository dependencies could not be checked.")

    locked = defaultdict(set)
    for pin in pins:
        key = pin["ecosystem"], pin["name"]
        locked[key].add((pin["version"], pin["lockfile"]))
    by_digest = defaultdict(list)
    for item in targets.values():
        for digest in item["image_digests"]:
            by_digest[digest].append(
                {
                    "revision": item["revision"],
                    "traffic_percent": item["traffic_percent"],
                    "tagged": item["tagged"],
                }
            )

    observed_digests = set()
    images = []
    rows = []
    omitted = 0
    for source, (digest, coordinates, skipped) in sorted(sources.items()):
        observed_digests.add(digest)
        serving = by_digest[digest]
        images.append(
            {
                "source": source,
                "image_digest": digest,
                "traffic_targets": serving[:limit],
                "targets_omitted": max(0, len(serving) - limit),
                "package_rows_skipped": skipped,
            }
        )
        if len(serving) > limit:
            gaps.add("Additional serving revision rows omitted.")
        if skipped["qualified_source"] or skipped["invalid_identity"]:
            gaps.add("Some image package identities could not be compared.")
        for ecosystem, name, deployed, advisory in sorted(coordinates):
            if len(rows) >= limit:
                omitted += 1
                continue
            matches = sorted(locked[ecosystem, name])
            versions = {version for version, _ in matches}
            if not matches:
                comparison = "no_pin_observed"
            elif len(versions) > 1:
                comparison = "multiple_locked_versions"
            elif deployed in versions:
                comparison = "same_version_string"
            else:
                comparison = "different_version_string"
            if len(matches) > PINS_PER_ROW:
                gaps.add("Additional candidate pin rows omitted.")
            rows.append(
                {
                    "source": source,
                    "image_digest": digest,
                    "ecosystem": ecosystem,
                    "package": name,
                    "deployed_version": deployed,
                    "advisory": advisory or None,
                    "comparison": comparison,
                    "origin_match": "unverified",
                    "candidate_pins": [
                        {
                            "version": version,
                            "lockfile": path,
                            "registry_origin": "public_pypi"
                            if ecosystem == "PyPI" and Path(path).name == "uv.lock"
                            else "unverified",
                        }
                        for version, path in matches[:PINS_PER_ROW]
                    ],
                    "candidate_pins_omitted": max(0, len(matches) - PINS_PER_ROW),
                }
            )
    if not sources:
        gaps.add("A digest-matched Syft or Grype report is required.")
    missing = sorted(set(by_digest) - observed_digests)
    if missing or any(not t["image_digests"] for t in targets.values()):
        gaps.add("Some serving images lack matching package evidence.")
    if omitted:
        gaps.add("Additional package comparisons omitted.")
    return {
        "rows": rows,
        "rows_omitted": omitted,
        "images": images,
        "lockfiles_read": len(files),
        "lockfile_errors": errors[:limit],
        "errors_omitted": max(0, len(errors) - limit),
        "unchecked_image_digests": missing[:limit],
        "unchecked_image_digests_omitted": max(0, len(missing) - limit),
    }, gaps
