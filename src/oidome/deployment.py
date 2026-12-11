"""Review a Cloud Run rollout and its accompanying local evidence."""

import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from oidome import artifact_repo, cloud_run, diff
from oidome.local_artifact import load_json

MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 50_000
OUTPUT_LIMIT = 200
IDENT = r"[a-z0-9][a-z0-9-]{0,62}"
SERVICE = rf"projects/{IDENT}/locations/{IDENT}/services/{IDENT}"
EMAIL = r"[A-Za-z0-9._+-]{1,128}@[A-Za-z0-9.-]{1,180}"
SHA256 = r"sha256:[0-9a-f]{64}"
DIGEST_REF = rf"[^\s@]+@({SHA256})"
PACKAGE = r"[@A-Za-z0-9][@A-Za-z0-9/_.+:~-]{0,199}"
ROLE = r"(?:roles|(?:projects|organizations)/[a-z0-9-]+/roles)/[A-Za-z0-9_.]{1,128}"


class Gap(ValueError):
    """A message safe to print about an unsupported input."""


def token(value, pattern):
    return isinstance(value, str) and bool(re.fullmatch(pattern, value, re.ASCII))


def obj(value):
    if not isinstance(value, dict):
        raise Gap("Expected a JSON object.")
    return value


def rows(value):
    if not isinstance(value, list) or len(value) > MAX_ROWS:
        raise Gap("Expected a JSON array within the row limit.")
    return value


def load(path):
    try:
        return load_json(path, MAX_BYTES)
    except ValueError:
        raise Gap("Could not read a bounded, regular JSON export.") from None


def listing(data, field):
    if isinstance(data, dict):
        if data.get("nextPageToken"):
            raise Gap("The export contains another page.")
        data = data.get(field)
    return rows(data)


def revision_name(service, value):
    if token(value, IDENT):
        return service + "/revisions/" + value
    if token(value, re.escape(service) + "/revisions/" + IDENT):
        return value
    raise Gap("A traffic target has no scoped revision.")


def traffic(service, name):
    amounts = defaultdict(int)
    tagged = set()
    for item in rows(service.get("trafficStatuses")):
        item = obj(item)
        revision = revision_name(name, item.get("revision"))
        percent = item.get("percent", 0)
        if type(percent) is not int or not 0 <= percent <= 100:
            raise Gap("Invalid traffic allocation.")
        amounts[revision] += percent
        tag = item.get("tag", "")
        if tag != "":
            if not token(tag, IDENT):
                raise Gap("A traffic target has an invalid revision tag.")
            tagged.add(revision)
    if sum(amounts.values()) != 100:
        raise Gap("The observed traffic allocations do not sum to 100.")
    return {
        rev: {
            "revision": rev,
            "traffic_percent": percent,
            "tagged": rev in tagged,
            "identity": None,
            "image_digests": [],
        }
        for rev, percent in sorted(amounts.items())
        if percent or rev in tagged
    }


def bind_revisions(active, data, gaps):
    by_name = defaultdict(list)
    for row in listing(data, "revisions"):
        row = obj(row)
        name = row.get("name")
        if not isinstance(name, str):
            raise Gap("A revision lacks its resource name.")
        if name in active:
            by_name[name].append(row)
    for name, target in active.items():
        matches = by_name[name]
        if len(matches) != 1:
            gaps.add("A traffic target has a missing or duplicate revision export.")
            continue
        revision = matches[0]
        email = revision.get("serviceAccount")
        if token(email, EMAIL):
            target["identity"] = email
        else:
            gaps.add("A traffic target has no valid runtime identity.")
        containers = revision.get("containers")
        if not isinstance(containers, list) or not 1 <= len(containers) <= OUTPUT_LIMIT:
            gaps.add("A traffic target has no container inventory.")
            continue
        digests = set()
        for container in containers:
            image = container.get("image") if isinstance(container, dict) else None
            match = re.fullmatch(DIGEST_REF, image) if isinstance(image, str) else None
            if match:
                digests.add(match[1])
            else:
                gaps.add("A revision image lacks an immutable SHA-256 manifest digest.")
        target["image_digests"] = sorted(digests)


def exposure(data, service):
    try:
        diff.validate(data, "exposure")
    except diff.InvalidReport:
        raise Gap("Expected a saved version 2 OIDome scan.") from None
    project = service.split("/")[1]
    reports = data["projects"] if data.get("scope") == "all-projects" else [data]
    for report in reports:
        if report.get("project") != project or cloud_run.RULE not in report["checks"]:
            continue
        for finding in report["findings"]:
            if (
                finding["rule"] == cloud_run.RULE
                and finding["id"] == f"{cloud_run.RULE}:{service}"
                and finding.get("provider") == "gcp"
                and finding.get("resource") == service
            ):
                audience = diff._public_audience(finding)
                if audience:
                    return [{"configured_audience_at_scan": audience}]
    raise Gap("No confirmed public audience for this service in the supplied scan.")


def iam_grants(data, identities):
    found = set()
    for item in listing(data, "results"):
        item = obj(item)
        for binding in rows(obj(item.get("policy")).get("bindings", [])):
            binding = obj(binding)
            members = rows(binding.get("members"))
            for member in members:
                if not isinstance(member, str):
                    raise Gap("Invalid policy member.")
                who = member.removeprefix("serviceAccount:")
                if member == who or who not in identities:
                    continue
                role, resource = binding.get("role"), item.get("resource")
                if not token(role, ROLE) or not token(
                    resource, r"//[a-z0-9.-]+\.googleapis\.com/[A-Za-z0-9_./@%-]{1,350}"
                ):
                    raise Gap("Unsupported resource or role in a matching binding.")
                found.add((who, resource, role, "condition" in binding))
    return [
        {
            "identity": email,
            "resource": resource,
            "role": role,
            "conditional": cond,
            "example_permission": {
                "roles/storage.objectViewer": "storage.objects.get",
                "roles/storage.objectCreator": "storage.objects.create",
                "roles/storage.objectAdmin": "storage.objects.delete",
                "roles/secretmanager.secretAccessor": "secretmanager.versions.access",
            }.get(role),
        }
        for email, resource, role, cond in sorted(found)
    ]


def audit_events(data, service):
    name = service["name"]
    log_name = (
        name.split("/locations/")[0] + "/logs/cloudaudit.googleapis.com%2Factivity"
    )
    events = set()
    for item in rows(data):
        item = obj(item)
        if item.get("logName") != log_name:
            continue
        payload = obj(item.get("protoPayload"))
        if payload.get("@type") != "type.googleapis.com/google.cloud.audit.AuditLog":
            raise Gap("Expected an Admin Activity audit payload.")
        if payload.get("serviceName") != "run.googleapis.com":
            continue
        if payload.get("resourceName") != name:
            continue
        method = payload.get("methodName")
        if method not in (
            "google.cloud.run.v2.Services.CreateService",
            "google.cloud.run.v2.Services.UpdateService",
        ):
            continue
        if obj(payload.get("status", {})).get("code", 0) != 0:
            continue
        actor = obj(payload.get("authenticationInfo")).get("principalEmail")
        stamp = item.get("timestamp")
        if not token(actor, EMAIL) or not token(
            stamp, r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z"
        ):
            raise Gap("An audit event lacks an attributable actor or timestamp.")
        try:
            datetime.fromisoformat(stamp)
        except ValueError:
            raise Gap("An audit event has an invalid timestamp.") from None
        response = obj(payload.get("response", {}))
        same_generation = (
            obj(item.get("operation", {})).get("last") is True
            and response.get("name") == name
            and token(service.get("uid"), r"[0-9a-fA-F-]{36}")
            and response.get("uid") == service["uid"]
            and token(service.get("generation"), r"[1-9][0-9]*")
            and response.get("generation") == service["generation"]
        )
        events.add((stamp, actor, method, same_generation))
    return [
        {
            "timestamp": stamp,
            "principal": actor,
            "method": method,
            "generation_match": same_generation,
        }
        for stamp, actor, method, same_generation in sorted(events)
    ]


REGIONAL = rf"regions/{IDENT}"
COMPUTE_SCOPE = rf"projects/{IDENT}/(?:{REGIONAL}|global)"
HOP_LIMIT = 20
# The field names and resource forms are from Connectivity Tests v1 Step.
FIREWALL_HOP = (
    "firewall",
    {
        "uri": rf"projects/{IDENT}/global/firewalls/{IDENT}",
        "policyUri": rf"(?:{COMPUTE_SCOPE}|locations/global)/firewallPolicies/{IDENT}",
    },
)
LEGACY_BALANCER_HOP = (
    "loadBalancer",
    {
        "backendUri": (
            rf"(?:{COMPUTE_SCOPE}/backendServices|projects/{IDENT}/(?:{REGIONAL}"
            rf"/targetPools|zones/{IDENT}/targetInstances))/{IDENT}"
        )
    },
)
HOP_FIELDS = {
    "APPLY_INGRESS_FIREWALL_RULE": FIREWALL_HOP,
    "APPLY_EGRESS_FIREWALL_RULE": FIREWALL_HOP,
    "APPLY_FORWARDING_RULE": (
        "forwardingRule",
        {"uri": rf"{COMPUTE_SCOPE}/forwardingRules/{IDENT}"},
    ),
    "ANALYZE_LOAD_BALANCER_BACKEND": (
        "loadBalancerBackendInfo",
        {
            "backendServiceUri": rf"{COMPUTE_SCOPE}/backendServices/{IDENT}",
            "networkEndpointGroupUri": (
                rf"projects/{IDENT}/(?:{REGIONAL}|zones/{IDENT}|global)"
                rf"/networkEndpointGroups/{IDENT}"
            ),
            "backendBucketUri": rf"projects/{IDENT}/global/backendBuckets/{IDENT}",
        },
    ),
    "ARRIVE_AT_INTERNAL_LOAD_BALANCER": LEGACY_BALANCER_HOP,
    "ARRIVE_AT_EXTERNAL_LOAD_BALANCER": LEGACY_BALANCER_HOP,
}


def neg_uri(data, service):
    group = obj(data)
    _, project, _, region, _, name = service.split("/")
    link = group.get("selfLink")
    if isinstance(link, str):
        for base in (
            "https://www.googleapis.com/compute/v1/",
            "https://compute.googleapis.com/compute/v1/",
        ):
            link = link.removeprefix(base)
    cloud_run = obj(group.get("cloudRun"))
    if (
        group.get("networkEndpointType") != "SERVERLESS"
        or cloud_run.get("service") != name
        or cloud_run.get("urlMask")
        or not token(
            link,
            rf"projects/{re.escape(project)}/regions/{re.escape(region)}/networkEndpointGroups/{IDENT}",
        )
        or link.rsplit("/", 1)[-1] != group.get("name")
    ):
        raise Gap(
            "The endpoint group does not directly identify this regional service."
        )
    return link


def _path_hops(steps):
    hops = []
    omitted = unverified = 0
    for step in steps:
        state = step.get("state")
        if state == "VIEWER_PERMISSION_MISSING":
            unverified += 1
            continue
        spec = HOP_FIELDS.get(state) if isinstance(state, str) else None
        if spec is None:
            continue
        field, identifiers = spec
        detail = step.get(field)
        if not isinstance(detail, dict):
            unverified += 1
            continue
        # Implied VPC firewalls have no resource URI.
        if (
            field == "firewall"
            and detail.get("firewallRuleType") == "IMPLIED_VPC_FIREWALL_RULE"
        ):
            hop = {"state": state, "rule_type": "implied"}
        else:
            hop = {"state": state}
            malformed = False
            for key, pattern in identifiers.items():
                value = detail.get(key)
                if value in (None, ""):
                    continue
                if token(value, pattern):
                    hop[key] = value
                else:
                    malformed = True
            if malformed or len(hop) == 1:
                unverified += 1
            if len(hop) == 1:
                continue
        if len(hops) < HOP_LIMIT:
            hops.append(hop)
        else:
            omitted += 1
    return hops, omitted, unverified


def _trace_endpoint(trace):
    endpoint = obj(trace.get("endpointInfo"))
    addresses = {}
    for key, field in (("sourceIp", "source_ip"), ("destinationIp", "destination_ip")):
        ip = endpoint.get(key)
        if not isinstance(ip, str) or "%" in ip:
            raise Gap("A matching trace lacks endpoint addresses.")
        try:
            addresses[field] = str(ipaddress.ip_address(ip))
        except ValueError:
            raise Gap("A matching trace has an invalid endpoint address.") from None
    port, protocol = endpoint.get("destinationPort"), endpoint.get("protocol")
    if type(port) is not int or not 0 < port <= 65535 or protocol not in ("TCP", "UDP"):
        raise Gap("A matching trace lacks a TCP or UDP destination port.")
    return {**addresses, "port": port, "protocol": protocol}


def connectivity(data, service, neg=None):
    details = obj(obj(data).get("reachabilityDetails"))
    result = details.get("result")
    if result not in ("REACHABLE", "UNREACHABLE"):
        raise Gap("The test has an inconclusive configuration analysis.")
    paths = []
    for trace_index, trace in enumerate(rows(details.get("traces"))):
        trace = obj(trace)
        steps = rows(trace.get("steps"))
        for index, step in enumerate(steps):
            step = obj(step)
            state = step.get("state")
            if state == "ARRIVE_AT_CLOUD_RUN_REVISION":
                if obj(step.get("cloudRunRevision")).get("serviceUri") != service:
                    continue
            elif state == "DELIVER" and neg is not None:
                delivery = obj(step.get("deliver"))
                if (
                    delivery.get("target") != "SERVERLESS_NEG"
                    or delivery.get("resourceUri") != neg
                ):
                    continue
            else:
                continue
            hops, omitted, unverified = _path_hops(steps[:index])
            path = {
                **_trace_endpoint(trace),
                "test_overall_configuration_result": result,
                "trace_index": trace_index,
                "modeled_hops": hops,
                "hops_omitted": omitted,
                "hops_unverified": unverified,
            }
            if state == "DELIVER":
                path["serverless_neg"] = neg
            paths.append(path)
            break
    if not paths:
        raise Gap("No supplied trace identifies arrival at this service.")
    return paths


def dns_records(data, ips):
    if not ips:
        raise Gap("No scoped network trace provided destination addresses to match.")
    matches = set()
    for record in listing(data, "rrsets"):
        record = obj(record)
        family = record.get("type")
        if family not in ("A", "AAAA"):
            continue
        for address in rows(record.get("rrdatas")):
            try:
                if not isinstance(address, str) or "%" in address:
                    raise ValueError
                ip = ipaddress.ip_address(address)
                if ip.version != (4 if family == "A" else 6):
                    raise ValueError
            except ValueError:
                raise Gap("Invalid DNS address record.") from None
            if str(ip) in ips:
                name = record.get("name")
                if not token(name, r"(?=.{1,254}$)(?:[a-zA-Z0-9_-]{1,63}\.)+"):
                    raise Gap("Invalid DNS name for a matching address.")
                matches.add((name.lower(), str(ip)))
    return [
        {"dns_name": name, "same_destination_ip": ip} for name, ip in sorted(matches)
    ]


def record_artifact(data, digests, kind):
    data = obj(data)
    source = obj(data.get("source"))
    if source.get("type") != "image":
        raise Gap("The artifact report does not identify a container image.")
    meta = "metadata" if kind == "sbom" else "target"
    digest = obj(source.get(meta)).get("manifestDigest")
    if not token(digest, SHA256) or digest not in digests:
        raise Gap("The supplied manifest digest cannot be joined to a traffic target.")
    result = set()
    key = "artifacts" if kind == "sbom" else "matches"
    for row in rows(data.get(key)):
        row = obj(row)
        package = row if kind == "sbom" else obj(row.get("artifact"))
        name, version = package.get("name"), package.get("version")
        if not token(name, PACKAGE) or not token(version, r"[A-Za-z0-9.+:!_~-]{1,160}"):
            raise Gap("Unsupported package name or version in the artifact report.")
        issue = ""
        if kind == "image_scan":
            issue = obj(row.get("vulnerability")).get("id")
            if not token(issue, r"[a-zA-Z0-9][A-Za-z0-9_.:-]{1,127}"):
                raise Gap("Unsupported advisory identifier in image scan.")
        result.add((name, version, issue))
    return digest, [
        {"package": name, "version": version, **({"advisory": issue} if issue else {})}
        for name, version, issue in sorted(result)
    ]


def provenance(data, digests):
    data = obj(data)
    if data.get("_type") != "https://in-toto.io/Statement/v1" or (
        data.get("predicateType") != "https://slsa.dev/provenance/v1"
    ):
        raise Gap("Expected an in-toto v1 statement with SLSA provenance v1.")
    matches = set()
    for subject in rows(data.get("subject")):
        value = obj(obj(subject).get("digest")).get("sha256")
        if token(value, r"[0-9a-f]{64}") and "sha256:" + value in digests:
            matches.add("sha256:" + value)
    if not matches:
        raise Gap("No provenance subject matches an allocated image digest.")
    build = obj(obj(data.get("predicate")).get("buildDefinition"))
    commits = set()
    for material in rows(build.get("resolvedDependencies", [])):
        commit = obj(obj(material).get("digest", {})).get("gitCommit")
        if token(commit, r"(?:[0-9a-f]{40}|[0-9a-f]{64})"):
            commits.add(commit)
    if not commits:
        raise Gap("No resolved dependency has a full Git commit digest.")
    if len(commits) > OUTPUT_LIMIT or len(matches) > OUTPUT_LIMIT:
        raise Gap("The provenance exceeds the supported subject or material limit.")
    return [
        {"subject_digests": sorted(matches), "material_git_commits": sorted(commits)}
    ]


def add_parser(commands):
    parser = commands.add_parser(
        "deployment", help="Review a rollout using local export files."
    )
    for name, description in (
        ("service", "Cloud Run v2 service"),
        ("revisions", "Cloud Run v2 revision list"),
        ("connectivity", "Google Cloud Connectivity Test"),
        (
            "neg",
            "Regional Compute serverless network endpoint group for a traced delivery",
        ),
        ("dns", "Cloud DNS record sets for addresses in a connectivity test"),
        ("exposure", "OIDome cloud scan with public audience evidence"),
        ("iam", "Cloud Asset searchAllIamPolicies results"),
        ("audit", "Cloud Audit Logs array"),
        ("provenance", "in-toto SLSA provenance v1 statement"),
        ("image-scan", "Grype JSON image vulnerability report"),
        ("sbom", "Syft JSON image package inventory"),
    ):
        parser.add_argument(
            "--" + name,
            type=Path,
            metavar="FILE",
            required=name in ("service", "revisions"),
            help=description + " JSON export.",
        )
    parser.add_argument(
        "--repo",
        type=Path,
        metavar="PATH",
        help="Compare serving image packages with pinned versions in this checkout.",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON.")
    parser.set_defaults(handler=run)


def analyze(args):
    report = {"service": None, "traffic_targets": [], "evidence": {}, "coverage": {}}
    gaps = set()
    coverage = report["coverage"]
    active = {}
    try:
        service = obj(load(args.service))
        name = service.get("name")
        if not token(name, SERVICE):
            raise Gap("Expected a full Cloud Run v2 service resource name.")
        report["service"] = name
        if service.get("reconciling", False) is not False:
            raise Gap("The service is reconciling. Traffic status is transient.")
        active = traffic(service, name)
        coverage["service"] = "reviewed"
    except Gap as exc:
        coverage["service"] = "incomplete"
        gaps.add(f"service: {exc}")
    try:
        if not active:
            raise Gap("Missing observed traffic allocation.")
        bind_revisions(active, load(args.revisions), gaps)
        coverage["revisions"] = "incomplete" if gaps else "reviewed"
    except Gap as exc:
        coverage["revisions"] = "incomplete"
        gaps.add(f"revisions: {exc}")

    evidence = report["evidence"]
    repo = getattr(args, "repo", None)
    image_sources = {}
    digests = {
        digest for target in active.values() for digest in target["image_digests"]
    }
    identities = {
        target["identity"] for target in active.values() if target["identity"]
    }
    neg = None
    for kind in (
        "neg",
        "connectivity",
        "dns",
        "exposure",
        "iam",
        "audit",
        "provenance",
        "image_scan",
        "sbom",
    ):
        path = getattr(args, kind)
        if path is None:
            coverage[kind] = "not_supplied"
            continue
        try:
            if report["service"] is None:
                raise Gap("Service scope is unknown.")
            data = load(path)
            digest = None
            if kind == "neg":
                if args.connectivity is None:
                    raise Gap("A connectivity test is required for this join.")
                neg = neg_uri(data, report["service"])
                result = [{"serverless_neg": neg}]
            elif kind == "connectivity":
                result = connectivity(data, report["service"], neg)
            elif kind == "dns":
                if coverage["connectivity"] != "reviewed":
                    raise Gap("A reviewed connectivity test is required for this join.")
                ips = {p["destination_ip"] for p in evidence["connectivity"]["rows"]}
                result = dns_records(data, ips)
            elif kind == "exposure":
                result = exposure(data, report["service"])
            elif kind == "iam":
                if not identities:
                    raise Gap("No runtime identity is available to match.")
                result = iam_grants(data, identities)
            elif kind == "audit":
                result = audit_events(data, service)
            elif kind == "provenance":
                result = provenance(data, digests)
            else:
                digest, result = record_artifact(data, digests, kind)
                if repo is not None:
                    coordinates, skipped = artifact_repo.image_packages(data, kind)
                    image_sources[kind] = (digest, coordinates, skipped)
            evidence[kind] = {
                "rows": result[:OUTPUT_LIMIT],
                "rows_omitted": max(0, len(result) - OUTPUT_LIMIT),
            }
            if digest:
                evidence[kind]["image_digest"] = digest
                evidence[kind]["other_image_digests_unchecked"] = len(
                    digests - {digest}
                )
            coverage[kind] = "reviewed"
            if kind == "connectivity" and any(
                path["hops_unverified"] or path["hops_omitted"] for path in result
            ):
                raise Gap("Some modeled hop identifiers were omitted or unverified.")
            if len(result) > OUTPUT_LIMIT:
                raise Gap("Additional evidence rows omitted from this report.")
        except Gap as exc:
            coverage[kind] = "incomplete"
            gaps.add(f"{kind}: {exc}")
    if repo is not None:
        joined, warnings = artifact_repo.compare(
            repo, image_sources, active, OUTPUT_LIMIT
        )
        if any(coverage[k] == "incomplete" for k in ("sbom", "image_scan")):
            warnings.add("Coverage of supplied image reports is incomplete.")
        if coverage["revisions"] != "reviewed":
            warnings.add("Coverage of serving revisions is incomplete.")
        evidence["repo"] = joined
        coverage["repo"] = "incomplete" if warnings else "reviewed"
        gaps.update(f"repo: {warning}" for warning in warnings)
    report["traffic_targets"] = list(active.values())[:OUTPUT_LIMIT]
    if len(active) > OUTPUT_LIMIT:
        coverage["service"] = "incomplete"
        gaps.add("Additional traffic targets omitted from this report.")
    report["errors"] = sorted(gaps)
    return report


def run(args):
    report = analyze(args)
    if args.json:
        print(json.dumps(report))
    else:
        print(report["service"] or "Unknown service")
        for item in report["traffic_targets"]:
            print(
                f"{item['traffic_percent']}% {item['revision']}"
                f"{' (tagged)' if item['tagged'] else ''}"
                f" — {item['identity'] or 'unknown identity'}"
            )
            for digest in item["image_digests"]:
                print(f"  {digest}")
        for kind, value in report["evidence"].items():
            print(f"{kind} ({value.get('image_digest', 'service scope')})")
            for row in value["rows"]:
                print("  " + json.dumps(row))
        print(
            "Export coverage: "
            + ", ".join(f"{k}={v}" for k, v in report["coverage"].items())
        )
        for gap in report["errors"]:
            print(gap)
    return int(bool(report["errors"]))
