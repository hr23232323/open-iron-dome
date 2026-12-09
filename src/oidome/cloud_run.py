"""Check service-level Cloud Run configuration using read-only gcloud commands."""

import json
import re

from oidome import iam
from oidome.gcloud import ReadError
from oidome.gcloud import read as _read
from oidome.iam import BROAD_ROLES, ROLE_LIMIT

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
BROAD_NEXT_STEP = (
    "Run this service as a dedicated service account with only the roles it needs."
)
SERVICE_KEY = re.compile(
    rf"(?:{re.escape(RULE)}|{re.escape(IDENTITY_RULE)})"
    r":projects/[^/]+/locations/([^/]+)/services/([^/]+)"
)
SERVICE_FORMAT = (
    f'json(metadata.name,metadata.labels."{LOCATION}",'
    f'metadata.annotations."{INGRESS}",metadata.annotations."{INVOKER_DISABLED}",'
    f'metadata.annotations."{LAST_MODIFIER}",metadata.annotations."{URLS}",'
    "spec.template.spec.serviceAccountName,"
    "status.url,status.conditions[].type,status.conditions[].lastTransitionTime)"
)
NEXT_STEP = "Confirm that unrestricted ingress and public invocation are intended."
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*")
# Principals that make a grant public. allAuthenticatedUsers is any Google account.
PUBLIC_AUDIENCES = {
    "allUsers": "anonymous",
    "allAuthenticatedUsers": "signed-in",
}
INVOKER_DISABLED_EVIDENCE = "Invoker IAM check disabled"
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
    """Return the member and role of the broadest unconditional public grant."""
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ReadError("Invalid IAM policy.")
    grants = {}
    for binding in policy.get("bindings", []):
        if not isinstance(binding, dict) or not isinstance(binding.get("role"), str):
            raise ReadError("Invalid IAM binding.")
        if binding["role"] in INVOKE_ROLES and "condition" not in binding:
            members = binding.get("members")
            if not isinstance(members, list):
                raise ReadError("Missing IAM members.")
            for member in PUBLIC_AUDIENCES:
                if member in members:
                    grants.setdefault(member, binding["role"])
    for member in PUBLIC_AUDIENCES:
        if member in grants:
            return member, grants[member]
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
        return {
            "ingress": ingress,
            "invocation": INVOKER_DISABLED_EVIDENCE,
            "audience": PUBLIC_AUDIENCES["allUsers"],
        }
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
    if grant is None:
        return None
    member, role = grant
    return {
        "ingress": ingress,
        "invocation": f"{member} has {role}",
        "audience": PUBLIC_AUDIENCES[member],
    }


def add_identity(result, roles):
    """Say what each public service's runtime account can do to the project.

    A public service running with a broad role gets a second finding, so the
    owner can accept "this is public" without also accepting "this is Editor".
    """
    identity = []
    for finding in result.findings:
        if finding["rule"] != RULE:
            continue
        account = finding["context"]["runtime_service_account"]
        held = iam.held_roles(roles, account)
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


def collect_services(result, progress, services_requested):
    """Add a finding for each Cloud Run service that anyone can invoke."""
    project = result.project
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
            return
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
