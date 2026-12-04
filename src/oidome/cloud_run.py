"""Check service-level Cloud Run configuration using read-only gcloud commands."""

import json
import os
import re
import shlex
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

# Each rule is one decision an owner can confirm on its own.
RULE = "gcp.cloud-run.unrestricted-invoker"
IDENTITY_RULE = "gcp.cloud-run.public-broad-identity"
RULES = (RULE, IDENTITY_RULE)
LOCATION = "cloud.googleapis.com/location"
INGRESS = "run.googleapis.com/ingress"
INVOKER_DISABLED = "run.googleapis.com/invoker-iam-disabled"
LAST_MODIFIER = "serving.knative.dev/lastModifier"
URLS = "run.googleapis.com/urls"
RUN_URL = re.compile(r"https://[a-z0-9.-]+\.run\.app/?")
REASON_LIMIT = 200
# Project roles that let an account change almost anything. A public service
# running as one of these hands that power to whoever takes the service over.
BROAD_ROLES = ("roles/owner", "roles/editor")
BROAD_NEXT_STEP = (
    "Run this service as a dedicated service account with only the roles it needs."
)
ROLE_NAME = re.compile(
    r"(?:roles|projects/[a-z0-9.:-]+/roles|organizations/[0-9]+/roles)/[A-Za-z0-9_.]+"
)
ROLE_LIMIT = 20
SERVICE_FORMAT = (
    f'json(metadata.name,metadata.labels."{LOCATION}",'
    f'metadata.annotations."{INGRESS}",metadata.annotations."{INVOKER_DISABLED}",'
    f'metadata.annotations."{LAST_MODIFIER}",metadata.annotations."{URLS}",'
    "spec.template.spec.serviceAccountName,"
    "status.url,status.conditions[].type,status.conditions[].lastTransitionTime)"
)
REPORT_LIMIT = 100
# Each project is its own quota consumer, so a few at a time is safe. Checking
# 27 real projects one by one took two minutes, longer than many agent timeouts.
PROJECT_WORKERS = 6
NEXT_STEP = "Confirm that unrestricted ingress and public invocation are intended."
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*")
# Principals that make a grant public. allAuthenticatedUsers is any Google account.
PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
# Predefined roles that include run.routes.invoke. Custom roles are not covered.
INVOKE_ROLES = frozenset(
    {
        "roles/run.invoker",
        "roles/run.servicesInvoker",
        "roles/run.developer",
        "roles/run.admin",
        "roles/editor",
        "roles/owner",
    }
)
# gcloud prints this on every command when it impersonates a service account,
# which is how many people use read-only credentials. It says nothing about
# whether the read was complete, so it is the one warning that is ignored.
IMPERSONATION_NOTICE = re.compile(
    rb"WARNING: This command is using service account impersonation\. "
    rb"All API calls will be executed as \[[^\]\n]*\]\.\s*"
)


class ReadError(Exception):
    """A safe description of a failed or incomplete provider read."""

    def __init__(self, reason, command=None, api_off_in=None):
        super().__init__(reason)
        self.command = command
        # The project whose Cloud Run API the provider says is not enabled.
        self.api_off_in = api_off_in


def _api_off_in(stderr):
    # Only trust the structured error details, and only for the Cloud Run API.
    # The consumer can be a quota project that differs from the scanned one.
    consumer = re.search(
        rb"^\s*consumer: projects/([a-z0-9][a-z0-9.:-]*)\s*$", stderr, re.M
    )
    if (
        consumer
        and re.search(rb"^\s*reason: SERVICE_DISABLED\s*$", stderr, re.M)
        and re.search(rb"^\s*service: run\.googleapis\.com\s*$", stderr, re.M)
    ):
        return consumer.group(1).decode()
    return None


def _gcloud_diagnostic(stderr, returncode):
    # Provider messages can contain account names, tokens and resource-controlled
    # text. Copy only recognized permission-denial phrases into scan output.
    message = stderr.decode("utf-8", errors="replace")
    if "SERVICE_DISABLED" in message or "API has not been used" in message:
        return (
            "Google Cloud reports the API is disabled or has never been used. "
            "Check the status of the API used by this command."
        )
    if "UNAUTHENTICATED" in message or any(
        phrase in message.lower()
        for phrase in (
            "active account selected",
            "reauthentication",
            "refreshing your current auth tokens",
        )
    ):
        return (
            "gcloud could not authenticate. Check your account with gcloud auth list."
        )
    denied = re.search(
        r"""\bPermission ['"](?:run\.services\.(?:list|getIamPolicy)|"""
        r"""serviceusage\.services\.use)['"] denied\b""",
        message,
        re.IGNORECASE | re.ASCII,
    )
    if denied:
        return f"Google Cloud: {denied.group()}. Check the account and resource."
    if "PERMISSION_DENIED" in message or "does not have permission" in message.lower():
        return "Google Cloud denied this read. Verify the active account and resource."
    if "NOT_FOUND" in message:
        return "Google Cloud reported NOT_FOUND. Verify the project ID and resource."
    return f"gcloud exited with code {returncode}. Inspect the full error locally."


def _read(args, output_format):
    # Keep credentials inside gcloud. Never relay its raw output or errors.
    env = {
        **os.environ,
        "CLOUDSDK_RUN_PLATFORM": "managed",
        "CLOUDSDK_CORE_DISABLE_PROMPTS": "true",
        "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
        "CLOUDSDK_COMPONENT_MANAGER_DISABLE_UPDATE_CHECK": "true",
        "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
        "CLOUDSDK_CORE_LOG_HTTP": "false",
    }
    command = ["gcloud", *args]
    try:
        result = subprocess.run(
            [
                *command,
                f"--format={output_format}",
                "--verbosity=warning",
                "--quiet",
            ],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=90,
        )
    except FileNotFoundError:
        raise ReadError("Install the Google Cloud CLI to run this check.") from None
    except subprocess.TimeoutExpired:
        raise ReadError("The gcloud read timed out.") from None
    except OSError:
        raise ReadError("Could not start gcloud.") from None
    if result.returncode:
        raise ReadError(
            _gcloud_diagnostic(result.stderr, result.returncode),
            shlex.join([*command, "--quiet", "--format=none"]),
            _api_off_in(result.stderr),
        )
    try:
        data = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        raise ReadError("gcloud returned invalid JSON.") from None
    # A global list can succeed while warning on stderr about unreachable regions.
    return data, bool(IMPERSONATION_NOTICE.sub(b"", result.stderr).strip())


@dataclass
class Scan:
    project: str
    listed: int | None = None
    checked: int = 0
    api_enabled: bool = True
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def coverage(self):
        return {
            "status": "incomplete" if self.errors else "complete",
            "listed": self.listed,
            "checked": self.checked,
            "errors": self.errors[:REPORT_LIMIT],
            "errors_omitted": max(0, len(self.errors) - REPORT_LIMIT),
        }

    def report(self):
        findings = sorted(
            self.findings,
            key=lambda item: (
                item["intentional"],
                item["severity"] != "high",
                item["id"],
            ),
        )
        return {
            "schema_version": 2,
            "project": self.project,
            "checks": list(RULES),
            "coverage": {**self.coverage(), "api_enabled": self.api_enabled},
            "findings": findings[:REPORT_LIMIT],
            "findings_omitted": max(0, len(findings) - REPORT_LIMIT),
        }

    def error(self, resource, reason):
        error = {"resource": resource, "reason": str(reason)}
        if isinstance(reason, ReadError) and reason.command:
            error["debug_command"] = reason.command
        self.errors.append(error)


def _service_id(metadata):
    if not isinstance(metadata, dict):
        raise ReadError("Missing service metadata.")
    labels = metadata.get("labels")
    region = labels.get(LOCATION) if isinstance(labels, dict) else None
    name = metadata.get("name")
    for value in (name, region):
        if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
            raise ReadError("Service name or location missing or invalid.")
    return region, name


def _public_grant(policy):
    """Return "<member> has <role>" for a public grant that allows invocation."""
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ReadError("Invalid IAM policy.")
    for binding in policy.get("bindings", []):
        if not isinstance(binding, dict) or not isinstance(binding.get("role"), str):
            raise ReadError("Invalid IAM binding.")
        if binding["role"] in INVOKE_ROLES and "condition" not in binding:
            members = binding.get("members")
            if not isinstance(members, list):
                raise ReadError("Missing IAM members.")
            for member in PUBLIC_MEMBERS:
                if member in members:
                    return f"{member} has {binding['role']}"
    return None


def _service_context(service):
    def read(*path):
        value = service
        for key in path:
            if not isinstance(value, dict):
                return None
            value = value.get(key)
        return value

    conditions = read("status", "conditions")
    ready_at = (
        next(
            (
                item.get("lastTransitionTime")
                for item in conditions
                if isinstance(item, dict) and item.get("type") == "Ready"
            ),
            None,
        )
        if isinstance(conditions, list)
        else None
    )
    # A service has more than one run.app address. Callers may use any of them.
    try:
        listed_urls = json.loads(read("metadata", "annotations", URLS) or "[]")
    except (TypeError, ValueError):
        listed_urls = []
    if not isinstance(listed_urls, list):
        listed_urls = []
    urls = sorted(
        {
            url
            for url in (read("status", "url"), *listed_urls)
            if isinstance(url, str) and RUN_URL.fullmatch(url)
        }
    )
    account = read("spec", "template", "spec", "serviceAccountName")
    if not isinstance(account, str) or not account:
        account = None
    return {
        "urls": urls,
        "last_ready_transition_at": ready_at,
        "last_modifier": read("metadata", "annotations", LAST_MODIFIER),
        "runtime_service_account": account,
        "uses_default_compute_account": (
            bool(
                re.fullmatch(r"[0-9]+-compute@developer\.gserviceaccount\.com", account)
            )
            if account
            else None
        ),
    }


def _evidence(project, region, name, annotations):
    if not isinstance(annotations, dict):
        raise ReadError("Invalid service annotations.")
    ingress = annotations.get(INGRESS, "all")
    if ingress in ("internal", "internal-and-cloud-load-balancing"):
        return None
    if ingress != "all":
        raise ReadError("Unrecognized ingress setting.")
    disabled = annotations.get(INVOKER_DISABLED, "false")
    if disabled == "true":
        return {"ingress": ingress, "invocation": "Invoker IAM check disabled"}
    if disabled != "false":
        raise ReadError("Unrecognized Invoker IAM setting.")
    policy, warned = _read(
        [
            "run",
            "services",
            "get-iam-policy",
            name,
            f"--region={region}",
            f"--project={project}",
        ],
        "json(bindings,etag)",
    )
    if warned:
        raise ReadError("gcloud warned while reading the service policy.")
    grant = _public_grant(policy)
    return {"ingress": ingress, "invocation": grant} if grant else None


def _project_roles(project):
    """Map each member of the project IAM policy to its project-level roles."""
    policy, warned = _read(["projects", "get-iam-policy", project], "json(bindings)")
    if warned:
        raise ReadError("gcloud warned while reading the project IAM policy.")
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ReadError("Invalid project IAM policy.")
    roles = {}
    for binding in policy.get("bindings", []):
        if (
            not isinstance(binding, dict)
            or not isinstance(binding.get("role"), str)
            or not isinstance(binding.get("members"), list)
        ):
            raise ReadError("Invalid project IAM binding.")
        if ROLE_NAME.fullmatch(binding["role"]):
            for member in binding["members"]:
                if isinstance(member, str):
                    roles.setdefault(member, set()).add(binding["role"])
    return roles


def _add_runtime_roles(result, progress):
    """Say what each public service's runtime account can do to the project.

    A public service running with a broad role gets a second finding, so the
    owner can accept "this is public" without also accepting "this is Editor".
    """
    if not result.findings:
        return
    if progress:
        progress("Reading project roles of runtime accounts…")
    try:
        roles = _project_roles(result.project)
    except ReadError as exc:
        result.error(f"projects/{result.project} IAM policy", exc)
        roles = None
    identity = []
    for finding in result.findings:
        account = finding["context"]["runtime_service_account"]
        held = None
        if roles is not None and account:
            held = sorted(
                roles.get(f"serviceAccount:{account}", ()),
                key=lambda role: (role not in BROAD_ROLES, role),
            )
        finding["context"]["runtime_account_project_roles"] = (
            None if held is None else held[:ROLE_LIMIT]
        )
        broad = [role for role in BROAD_ROLES if held and role in held]
        if broad:
            identity.append(
                {
                    "id": f"{IDENTITY_RULE}:{finding['resource']}",
                    "rule": IDENTITY_RULE,
                    "provider": "gcp",
                    "resource": finding["resource"],
                    "severity": "high",
                    "evidence": {
                        "runtime_service_account": account,
                        "broad_roles": broad,
                    },
                    "next_step": BROAD_NEXT_STEP,
                }
            )
    result.findings.extend(identity)


def _collect(project, progress, services_requested=()):
    result = Scan(project)
    if project.isdecimal():
        result.error(
            project,
            "You supplied a project number. Cloud Run requires a project ID here. "
            "Copy the ID from the Google Cloud Console project picker and rerun "
            "with --project YOUR_PROJECT_ID.",
        )
        return result
    if progress:
        progress("Discovering Cloud Run services…")
    try:
        args = ["run", "services", "list", f"--project={project}"]
        if services_requested:
            names = sorted({selector.split("/")[-1] for selector in services_requested})
            args.append(
                "--filter=" + " OR ".join(f"metadata.name={name}" for name in names)
            )
        services, warned = _read(args, SERVICE_FORMAT)
        if not isinstance(services, list):
            raise ReadError("Expected a list of services.")
    except ReadError as exc:
        if exc.api_off_in != project:
            result.error(project, exc)
            return result
        # Google deletes Cloud Run resources when the API is disabled, so a
        # project with the API off has no services. This is a complete answer.
        result.api_enabled = False
        services, warned = [], False

    if services_requested:
        selected = []
        matched = set()
        for service in services:
            metadata = service.get("metadata") if isinstance(service, dict) else None
            try:
                region, name = _service_id(metadata)
            except ReadError:
                result.error(
                    project, "Could not identify a service in the filtered inventory."
                )
                continue
            selectors = {name, f"{region}/{name}"}.intersection(services_requested)
            if selectors:
                matched.update(selectors)
                selected.append(service)
        for selector in sorted(set(services_requested) - matched):
            result.error(
                selector, "Requested service was not observed in the inventory."
            )
        services = selected

    result.listed = len(services)
    if warned:
        result.error(project, "gcloud warned during discovery. Coverage is uncertain.")
    for position, service in enumerate(services, start=1):
        if progress:
            progress(f"Checking Cloud Run service {position}/{result.listed}…")
        resource = project
        try:
            metadata = service.get("metadata") if isinstance(service, dict) else None
            region, name = _service_id(metadata)
            resource = f"projects/{project}/locations/{region}/services/{name}"
            evidence = _evidence(project, region, name, metadata.get("annotations", {}))
        except ReadError as exc:
            result.error(resource, exc)
            continue
        result.checked += 1
        if evidence:
            finding_id = f"{RULE}:{resource}"
            result.findings.append(
                {
                    "id": finding_id,
                    "rule": RULE,
                    "provider": "gcp",
                    "resource": resource,
                    "severity": "info",
                    "context": _service_context(service),
                    "evidence": evidence,
                    "next_step": NEXT_STEP,
                }
            )
    _add_runtime_roles(result, progress)
    return result


def _review(result, intentional_ids, reasons=None):
    for finding in result.findings:
        finding["intentional"] = finding["id"] in intentional_ids
        # The owner's recorded reason, so a later review can see why.
        reason = (reasons or {}).get(finding["id"]) if finding["intentional"] else None
        finding["intent_reason"] = reason[:REASON_LIMIT] if reason else None
    return {finding["id"] for finding in result.findings if finding["intentional"]}


def _add_unmatched(report, lines, matched):
    unmatched = [
        line for line, finding_id in lines.items() if finding_id not in matched
    ]
    if unmatched:
        report["intent_review"] = {
            "unmatched_lines": unmatched[:REPORT_LIMIT],
            "lines_omitted": max(0, len(unmatched) - REPORT_LIMIT),
        }


def scan(
    project,
    intentional_ids: frozenset[str] = frozenset(),
    *,
    progress: Callable[[str], None] | None = None,
    intent_lines: dict[int, str] | None = None,
    intent_reasons: dict[str, str] | None = None,
    services=(),
):
    result = _collect(project, progress, services)
    lines = {}
    for line, key in (intent_lines or {}).items():
        # Keep malformed entries visible, but ignore decisions outside this scope.
        parts = key.split("/")
        if (
            len(parts) == 6
            and parts[0] in {f"{rule}:projects" for rule in RULES}
            and parts[2] == "locations"
            and parts[4] == "services"
        ):
            _, owner, _, region, _, name = parts
            if owner != project or (
                services and name not in services and f"{region}/{name}" not in services
            ):
                continue
        lines[line] = key
    matched = _review(result, intentional_ids.union(lines.values()), intent_reasons)
    report = result.report()
    if services:
        report["services_requested"] = sorted(set(services))
    _add_unmatched(report, lines, matched)
    return report


def scan_all(*, progress=None, intent_lines=None, intent_reasons=None):
    discovery = Scan("visible projects")
    if progress:
        progress("Discovering visible Google Cloud projects…")
    projects = set()
    try:
        inventory, warned = _read(
            ["projects", "list", "--filter=lifecycleState=ACTIVE"], "json(projectId)"
        )
        if not isinstance(inventory, list):
            raise ReadError("Expected a list of projects.")
        for item in inventory:
            project = item.get("projectId") if isinstance(item, dict) else None
            if isinstance(project, str) and re.fullmatch(
                r"[a-z0-9][a-z0-9.:-]*", project
            ):
                projects.add(project)
            else:
                discovery.error("project inventory", "Missing or invalid project ID.")
        discovery.listed = len(projects)
        if warned:
            discovery.error(
                "project inventory", "gcloud warned during project discovery."
            )
    except ReadError as exc:
        discovery.error("project inventory", exc)

    reports = []
    matched = set()
    lines = intent_lines or {}
    expected = frozenset(lines.values())
    ordered = sorted(projects)
    with ThreadPoolExecutor(max_workers=PROJECT_WORKERS) as pool:
        results = pool.map(lambda project: _collect(project, None), ordered)
        for index, result in enumerate(results, 1):
            if progress:
                progress(f"Checked {index}/{len(ordered)} projects…")
            matched.update(_review(result, expected, intent_reasons))
            reports.append(result.report())
            if not result.errors:
                discovery.checked += 1
    coverage = discovery.coverage()
    if discovery.checked != len(projects):
        coverage["status"] = "incomplete"
    report = {
        "schema_version": 2,
        "scope": "all-projects",
        "checks": list(RULES),
        "coverage": coverage,
        "projects": reports,
    }
    _add_unmatched(report, lines, matched)
    return report
