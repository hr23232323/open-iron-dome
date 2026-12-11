"""Compare explicitly supplied browser artifacts and OpenAPI declarations offline."""

import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from oidome import local_artifact, request_logs
from oidome.cloud_run import IDENTIFIER, SECRET_WORDS

FILE_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_PATHS = 512
MAX_TEMPLATE_SEGMENTS = 2_000_000
OUTPUT_LIMIT = 100
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ABSOLUTE = re.compile(r"""https?://[^\s"'<>\\`]+""", re.IGNORECASE)
ASSIGNMENT = re.compile(
    r"""(?<![\w$])(["']?)([A-Z][A-Z0-9_]{0,79})\1\s*[:=]\s*["'][^"'\r\n]"""
)
PARAMETER = re.compile(r"\{[A-Za-z0-9_.-]+\}")
# The public wrapper caches raw URLs including sensitive paths and query strings.
_split = getattr(urlsplit, "__wrapped__", urlsplit)


def add_parser(commands):
    parser = commands.add_parser(
        "client", help="Review local browser and API evidence."
    )
    parser.add_argument("--har", type=Path, help="Browser HTTP archive (HAR JSON).")
    parser.add_argument(
        "--request-log", type=Path, help="Local Cloud Run request-log JSON array."
    )
    parser.add_argument("--project", help="Project ID for the request log.")
    parser.add_argument(
        "--service", metavar="REGION/NAME", help="Service for the request log."
    )
    parser.add_argument("--previous-har", type=Path, help="Earlier session to compare.")
    parser.add_argument(
        "--bundle",
        type=Path,
        action="append",
        default=[],
        help="Shipped JS or HTML; repeatable.",
    )
    parser.add_argument(
        "--previous-bundle",
        type=Path,
        action="append",
        default=[],
        help="Earlier release's shipped JS or HTML; repeatable.",
    )
    parser.add_argument("--openapi", type=Path, help="Published OpenAPI 3.x JSON.")
    parser.add_argument(
        "--previous-openapi", type=Path, help="Earlier published document."
    )
    parser.add_argument(
        "--server-openapi", type=Path, help="Server-generated document."
    )
    parser.add_argument(
        "--api-base",
        help="Exact API base URL for matching browser or service requests.",
    )
    parser.add_argument("--json", action="store_true", help="Emit the review as JSON.")
    parser.set_defaults(handler=run)


def _url(value):
    if (
        not isinstance(value, str)
        or len(value) > 8192
        or any(ord(c) <= 32 or ord(c) == 127 for c in value)
        or "\\" in value
    ):
        raise ValueError
    parts = _split(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError
    host = parts.hostname.lower()
    if "%" in host:
        raise ValueError
    if ":" in host:
        host = f"[{ipaddress.IPv6Address(host).compressed}]"
    else:
        host = host.removesuffix(".")
        if len(host) > 253 or not all(DNS_LABEL.fullmatch(p) for p in host.split(".")):
            raise ValueError
    port = parts.port
    if port is not None and port != (443 if parts.scheme == "https" else 80):
        host += f":{port}"
    authority = parts.netloc.rsplit("@", 1)[-1]
    if not re.fullmatch(
        r"(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]+)?", authority
    ):
        raise ValueError
    return f"{parts.scheme}://{host}", parts.path or "/"


def _issue(coverage, code):
    if code not in coverage["gaps"]:
        coverage["gaps"].append(code)


def _bundle(raw, source, coverage, origins, evidence):
    for index, match in enumerate(ABSOLUTE.finditer(raw)):
        if index >= MAX_ENTRIES:
            _issue(coverage, "url_literal_limit")
            break
        try:
            origin, _ = _url(match[0])
        except ValueError:
            _issue(coverage, "unparsed_url_literal")
            continue
        origins[origin].add(source)
    seen = set()
    for index, match in enumerate(ASSIGNMENT.finditer(raw)):
        if index >= MAX_ENTRIES:
            _issue(coverage, "assignment_limit")
            break
        name = match[2]
        if name in seen or not (
            SECRET_WORDS.intersection(name.split("_"))
            or name.endswith(("_DSN", "DATABASE_URL"))
        ):
            continue
        seen.add(name)
        evidence.append(
            {"source": source, "name": name, "character_offset": match.start(2)}
        )


def _security(value):
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError
    alternatives = set()
    for option in value:
        if not isinstance(option, dict):
            raise ValueError
        required = []
        for scheme, scopes in option.items():
            if (
                not scheme
                or not isinstance(scopes, list)
                or not all(isinstance(scope, str) for scope in scopes)
            ):
                raise ValueError
            required.append((scheme, tuple(sorted(set(scopes)))))
        alternatives.add(tuple(sorted(required)))
    return frozenset(alternatives or [()])


def _access(policy):
    if policy is None:
        return "unspecified"
    return "anonymous_allowed" if () in policy else "required"


def _spec(data, coverage):
    if (
        not isinstance(data, dict)
        or not re.fullmatch(r"3\.[01]\.\d+", str(data.get("openapi")))
        or not isinstance(data.get("paths"), dict)
    ):
        raise ValueError
    try:
        if "security" in data and data["security"] is None:
            raise ValueError
        default = _security(data.get("security"))
    except ValueError:
        _issue(coverage, "invalid_security_declaration")
        default = False
    paths = {}
    for row, (path, item) in enumerate(data["paths"].items(), 1):
        if row > MAX_PATHS:
            _issue(coverage, "path_limit")
            break
        if path.startswith("x-"):
            continue
        if (
            not path.startswith("/")
            or len(path) > 2048
            or any(ord(c) < 33 or c in "?#\\" for c in path)
            or not isinstance(item, dict)
            or "$ref" in item
            or "servers" in item
        ):
            _issue(coverage, "unsupported_path")
            continue
        segments = path.split("/")
        if any(("{" in p or "}" in p) and not PARAMETER.fullmatch(p) for p in segments):
            _issue(coverage, "unsupported_template")
            continue
        shape = tuple(None if PARAMETER.fullmatch(p) else p for p in segments)
        if shape in paths:
            _issue(coverage, "duplicate_path_shape")
            paths[shape] = {}
            continue
        methods = paths[shape] = {}
        for method, operation in item.items():
            if method not in METHODS:
                if method not in {
                    "parameters",
                    "summary",
                    "description",
                } and not method.startswith("x-"):
                    _issue(coverage, "unsupported_operation")
                continue
            if not isinstance(operation, dict) or {"$ref", "servers"}.intersection(
                operation
            ):
                _issue(coverage, "unsupported_operation")
                continue
            if "security" in operation:
                try:
                    if operation["security"] is None:
                        raise ValueError
                    methods[method] = (row, _security(operation["security"]))
                except ValueError:
                    _issue(coverage, "invalid_security_declaration")
            elif default is not False:
                methods[method] = (row, default)
    coverage["operations"] = sum(map(len, paths.values()))
    return paths


def _method(value):
    if (
        not isinstance(value, str)
        or not value.isupper()
        or value.lower() not in METHODS
    ):
        raise ValueError
    return value.lower()


def _service_requests(data, coverage, scope):
    if not isinstance(data, list):
        raise ValueError
    if len(data) > MAX_ENTRIES:
        _issue(coverage, "entry_limit")
    coverage.update(
        entries_checked=min(MAX_ENTRIES, len(data)),
        scoped_request_rows=0,
        outside_scope_rows=0,
        unclassified_rows=0,
        unusable_scoped_rows=0,
    )
    rows = []
    for row, event in enumerate(data[:MAX_ENTRIES], 1):
        try:
            in_scope = request_logs._in_scope(event, *scope)
        except (TypeError, ValueError, KeyError):
            coverage["unclassified_rows"] += 1
            _issue(coverage, "unclassified_request")
            continue
        if not in_scope:
            coverage["outside_scope_rows"] += 1
            continue
        coverage["scoped_request_rows"] += 1
        try:
            http = event["httpRequest"]
            status = http["status"]
            if type(status) is not int or not 100 <= status <= 599:
                raise ValueError
            origin, path = _url(http["requestUrl"])
            rows.append((row, origin, path, _method(http["requestMethod"]), status))
        except (TypeError, ValueError, KeyError):
            coverage["unusable_scoped_rows"] += 1
            _issue(coverage, "unusable_request")
    return rows


def _har(data, coverage):
    entries = data["log"]["entries"]
    if not isinstance(entries, list):
        raise ValueError
    if len(entries) > MAX_ENTRIES:
        _issue(coverage, "entry_limit")
    rows = []
    for row, entry in enumerate(entries[:MAX_ENTRIES], 1):
        try:
            req = entry["request"]
            url = req["url"]
            if isinstance(url, str) and url.startswith(("data:", "blob:", "about:")):
                continue
            origin, path = _url(url)
            rows.append((row, origin, path, _method(req["method"]), None))
        except (AttributeError, KeyError, TypeError, ValueError):
            _issue(coverage, "unusable_request")
    coverage["http_requests"] = len(rows)
    coverage["entries_checked"] = min(MAX_ENTRIES, len(entries))
    return rows


def _inventory(paths, rows, base, coverage, supported, *, service_log=False):
    by_length = defaultdict(list)
    for shape in paths:
        if None in shape:
            by_length[len(shape)].append(shape)
    unmatched = []
    matched = Counter()
    unchecked = 0
    remaining = MAX_TEMPLATE_SEGMENTS
    in_base = 0
    for row, origin, path, method, status in rows:
        if origin != base[0] or not (path == base[1] or path.startswith(base[1] + "/")):
            continue
        in_base += 1
        relative = path[len(base[1]) :] or "/"
        segments = tuple(relative.split("/"))
        shape = segments
        if shape not in paths:
            templates = by_length[len(segments)]
            cost = len(segments) * len(templates)
            if cost > remaining:
                unchecked += 1
                _issue(coverage, "template_comparison_limit")
                continue
            remaining -= cost
            candidates = [
                candidate
                for candidate in templates
                if all(
                    a == b or (a is None and b)
                    for a, b in zip(candidate, segments, strict=True)
                )
            ]
            if len(candidates) > 1:
                unchecked += 1
                _issue(coverage, "ambiguous_request_template")
                continue
            if candidates:
                shape = candidates[0]
        if method in paths.get(shape, {}):
            matched[paths[shape][method][0], method.upper(), status] += 1
        elif supported:
            if service_log:
                unmatched.append(
                    {"log_entry": row, "method": method.upper(), "status": status}
                )
            else:
                unmatched.append({"har_entry": row, "method": method.upper()})
        else:
            unchecked += 1
    prefix = ""
    if service_log:
        prefix = "log_"
        coverage["outside_api_base_rows"] = len(rows) - in_base
        coverage["api_base_rows"] = in_base
        if not in_base:
            _issue(coverage, "empty_api_sample")
    match_rows = []
    for (row, method, status), count in sorted(matched.items()):
        match = {"path_item": row, "method": method, "requests": count}
        if service_log:
            match["status"] = status
        match_rows.append(match)
    return {
        prefix + "matched": match_rows,
        prefix + "unmatched": unmatched,
        prefix + "unverified_requests": unchecked,
    }


def _compare(current, other, old, current_complete):
    changes = []
    for path, methods in other.items():
        for method, (row, before) in methods.items():
            operation = current.get(path, {}).get(method)
            if operation is None:
                if not old and current_complete:
                    changes.append({"server_path_item": row, "method": method.upper()})
            elif old and before != operation[1]:
                changes.append(
                    {
                        "previous_path_item": row,
                        "path_item": operation[0],
                        "method": method.upper(),
                        "previous": _access(before),
                        "current": _access(operation[1]),
                    }
                )
    return changes


def _print_review(report):
    state = "complete" if report["complete"] else "incomplete"
    print(f"Client artifact review — {state}")
    if scope := report.get("request_log_scope"):
        print(
            f"Service log scope — {scope['project']} / "
            f"{scope['region']}/{scope['service']}"
        )
    for source, coverage in report["coverage"].items():
        details = [
            f"{value} {key.replace('_', ' ')}"
            for key, value in coverage.items()
            if key != "gaps"
        ]
        details += [gap.replace("_", " ") for gap in coverage["gaps"]]
        print(f"  {source} — {', '.join(details) or 'processed'}")
    for origin in report["origins"]:
        print(f"Origin {origin['origin']} — {', '.join(origin['sources'])}")
    for key, label in (
        ("origins_first_seen_in_current_har", "First seen in current session"),
        ("origins_first_seen_in_current_bundles", "First referenced in current build"),
    ):
        for origin in report.get(key, []):
            print(f"{label} — {origin}")
    for row in report["bundle_config_candidates"]:
        print(
            f"Check literal assignment of {row['name']} in "
            f"{row['source']} at character {row['character_offset']}."
        )
    for row in report.get("matched", []):
        print(
            f"Matched {row['requests']} request(s) to published "
            f"{row['method']} path item {row['path_item']}."
        )
    for row in report.get("unmatched", []):
        print(
            f"Check HAR entry {row['har_entry']} — "
            f"no matching published {row['method']} operation."
        )
    if unchecked := report.get("unverified_requests"):
        print(f"{unchecked} request(s) could not be matched conclusively.")
    for row in report.get("log_matched", []):
        print(
            f"Service logged HTTP {row['status']} for {row['requests']} request(s) "
            f"matching published {row['method']} path item {row['path_item']}."
        )
    for row in report.get("log_unmatched", []):
        print(
            f"Check service log entry {row['log_entry']} — HTTP {row['status']} "
            f"with no matching published {row['method']} operation."
        )
    if unchecked := report.get("log_unverified_requests"):
        print(f"{unchecked} service log request(s) could not be matched conclusively.")
    for row in report.get("server_operations_missing_from_published", []):
        print(
            f"Check server {row['method']} path item {row['server_path_item']} "
            "missing from the published specification."
        )
    for row in report.get("declared_auth_changes", []):
        before = row["previous"].replace("_", " ")
        now = row["current"].replace("_", " ")
        print(
            f"Declared authentication changed for {row['method']} path item "
            f"{row['path_item']} — {before} to {now} "
            f"(previous path item {row['previous_path_item']})."
        )
    for field, count in report["omitted"].items():
        print(f"{field} — {count} additional rows omitted.")


def run(args):
    bundles = args.bundle
    if (
        not (bundles or args.har or args.openapi or args.request_log)
        or len(bundles) + len(args.previous_bundle) > 16
    ):
        print("Supply a HAR, an OpenAPI file or up to 16 shipped bundle files.")
        return 2
    if (args.previous_openapi or args.server_openapi) and not args.openapi:
        print("API comparisons require --openapi.")
        return 2
    if args.previous_bundle and not bundles:
        print("Earlier bundles require a current --bundle.")
        return 2
    if args.previous_har and not args.har:
        print("An earlier HAR requires --har.")
        return 2
    scope = None
    if args.request_log:
        service = (args.service or "").split("/")
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.:\-]*", args.project or "")
            or len(service) != 2
            or not all(IDENTIFIER.fullmatch(part) for part in service)
        ):
            print("A request log requires --project ID and --service REGION/NAME.")
            return 2
        if not args.openapi:
            print("Comparing service requests requires --openapi.")
            return 2
        scope = (args.project, *service)
    elif args.project is not None or args.service is not None:
        print("Use --project and --service with --request-log.")
        return 2
    if (args.har or args.request_log) and args.openapi and not args.api_base:
        print("Comparing requests with a specification requires --api-base.")
        return 2
    base = None
    if args.api_base:
        try:
            origin, path = _url(args.api_base)
            if (
                any(c in args.api_base for c in "?#")
                or "@" in _split(args.api_base).netloc
            ):
                raise ValueError
            base = (origin, path.rstrip("/"))
        except ValueError:
            print("Use an HTTP(S) API base without user info, query or fragment.")
            return 2
    sources = {}
    origins = defaultdict(set)
    config = []
    artifacts = {}
    files = [(f"bundle_{index}", file) for index, file in enumerate(bundles, 1)]
    previous_bundles = {
        f"previous_bundle_{index}": file
        for index, file in enumerate(args.previous_bundle, 1)
    }
    current_bundles = {name for name, _ in files}
    files.extend(previous_bundles.items())
    files.extend(
        (key, getattr(args, key))
        for key in (
            "openapi",
            "server_openapi",
            "previous_openapi",
            "har",
            "previous_har",
            "request_log",
        )
    )
    for name, file in files:
        if file is None:
            continue
        coverage = sources[name] = {"gaps": []}
        try:
            if name in current_bundles or name in previous_bundles:
                raw = local_artifact.read_bytes(file, FILE_BYTES).decode("utf-8-sig")
                _bundle(raw, name, coverage, origins, config)
                continue
            data = local_artifact.load_json(file, FILE_BYTES)
            if name.endswith("har"):
                artifacts[name] = _har(data, coverage)
                for _, origin, _, _, _ in artifacts[name]:
                    origins[origin].add(name)
            elif name == "request_log":
                artifacts[name] = _service_requests(data, coverage, scope)
            else:
                artifacts[name] = _spec(data, coverage)
        except (KeyError, OSError, RecursionError, TypeError, ValueError):
            _issue(coverage, "unreadable_or_invalid_artifact")
    report = {
        "coverage": sources,
        "origins": [
            {"origin": key, "sources": sorted(origins[key])} for key in sorted(origins)
        ],
        "bundle_config_candidates": config,
    }
    if scope:
        report["request_log_scope"] = dict(
            zip(("project", "region", "service"), scope, strict=True)
        )
    if "openapi" in artifacts:
        paths = artifacts["openapi"]
        supported = not sources["openapi"]["gaps"]
        if args.har and "har" in artifacts:
            report.update(
                _inventory(paths, artifacts["har"], base, sources["har"], supported)
            )
        if "request_log" in artifacts:
            report.update(
                _inventory(
                    paths,
                    artifacts["request_log"],
                    base,
                    sources["request_log"],
                    supported,
                    service_log=True,
                )
            )
        for source, field in (
            ("previous_openapi", "declared_auth_changes"),
            ("server_openapi", "server_operations_missing_from_published"),
        ):
            if source in artifacts:
                report[field] = _compare(
                    paths, artifacts[source], source == "previous_openapi", supported
                )
    if args.previous_har and all(
        not sources[key]["gaps"] for key in ("har", "previous_har")
    ):
        report["origins_first_seen_in_current_har"] = sorted(
            origin
            for origin, seen in origins.items()
            if "har" in seen and "previous_har" not in seen
        )
    if previous_bundles and all(
        not sources[key]["gaps"] for key in current_bundles.union(previous_bundles)
    ):
        report["origins_first_seen_in_current_bundles"] = sorted(
            origin
            for origin, seen in origins.items()
            if not seen.isdisjoint(current_bundles)
            and seen.isdisjoint(previous_bundles)
        )
    omitted = {}
    for field, entries in list(report.items()):
        if isinstance(entries, list) and len(entries) > OUTPUT_LIMIT:
            omitted[field] = len(entries) - OUTPUT_LIMIT
            report[field] = entries[:OUTPUT_LIMIT]
    report["omitted"] = omitted
    complete = not omitted and all(not src["gaps"] for src in sources.values())
    report["complete"] = complete
    if args.json:
        print(json.dumps(report))
    else:
        _print_review(report)
    return 0 if complete else 1
