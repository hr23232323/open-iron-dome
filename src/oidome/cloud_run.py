"""Check service-level Cloud Run configuration using read-only gcloud commands."""

import json
import os
import re
import subprocess
from dataclasses import dataclass, field

RULE = "gcp.cloud-run.unrestricted-invoker"
LOCATION = "cloud.googleapis.com/location"
INGRESS = "run.googleapis.com/ingress"
INVOKER_DISABLED = "run.googleapis.com/invoker-iam-disabled"
SERVICE_FORMAT = (
    f'json(metadata.name,metadata.labels."{LOCATION}",'
    f'metadata.annotations."{INGRESS}",metadata.annotations."{INVOKER_DISABLED}")'
)
REPORT_LIMIT = 100
NEXT_STEP = "Confirm that unrestricted ingress and public invocation are intended."
IDENTIFIER = re.compile(r"[a-z][a-z0-9-]*")


class ReadError(Exception):
    """A safe description of a failed or incomplete provider read."""


def _read(project, args, output_format):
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
    try:
        result = subprocess.run(
            [
                "gcloud",
                "run",
                "services",
                *args,
                f"--project={project}",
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
            "Read failed. Check gcloud sign-in, API access and permissions."
        )
    try:
        data = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        raise ReadError("gcloud returned invalid JSON.") from None
    # A global list can succeed while warning on stderr about unreachable regions.
    return data, bool(result.stderr.strip())


@dataclass
class Scan:
    project: str
    listed: int | None = None
    checked: int = 0
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def report(self):
        findings = sorted(
            self.findings, key=lambda item: (item["intentional"], item["id"])
        )
        return {
            "schema_version": 1,
            "project": self.project,
            "check": RULE,
            "coverage": {
                "status": "incomplete" if self.errors else "complete",
                "listed": self.listed,
                "checked": self.checked,
                "errors": self.errors[:REPORT_LIMIT],
                "errors_omitted": max(0, len(self.errors) - REPORT_LIMIT),
            },
            "findings": findings[:REPORT_LIMIT],
            "findings_omitted": max(0, len(findings) - REPORT_LIMIT),
        }

    def error(self, resource, reason):
        self.errors.append({"resource": resource, "reason": reason})


def _service_id(metadata):
    labels = metadata.get("labels")
    region = labels.get(LOCATION) if isinstance(labels, dict) else None
    name = metadata.get("name")
    for value in (name, region):
        if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
            raise ReadError("Service name or location missing or invalid.")
    return region, name


def _has_public_invoker(policy):
    if not isinstance(policy, dict) or not isinstance(policy.get("bindings", []), list):
        raise ReadError("Invalid IAM policy.")
    for binding in policy.get("bindings", []):
        if not isinstance(binding, dict) or not isinstance(binding.get("role"), str):
            raise ReadError("Invalid IAM binding.")
        if binding["role"] == "roles/run.invoker" and "condition" not in binding:
            members = binding.get("members")
            if not isinstance(members, list):
                raise ReadError("Missing IAM members.")
            if "allUsers" in members:
                return True
    return False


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
        project, ["get-iam-policy", name, f"--region={region}"], "json(bindings,etag)"
    )
    if warned:
        raise ReadError("gcloud warned while reading the service policy.")
    if _has_public_invoker(policy):
        return {"ingress": ingress, "invocation": "allUsers has roles/run.invoker"}
    return None


def scan(project, intentional_ids: frozenset[str] = frozenset()):
    result = Scan(project)
    try:
        services, warned = _read(project, ["list"], SERVICE_FORMAT)
        if not isinstance(services, list):
            raise ReadError("Expected a list of services.")
    except ReadError as exc:
        result.error(project, str(exc))
        return result.report()

    result.listed = len(services)
    if warned:
        result.error(project, "gcloud warned during discovery. Coverage is uncertain.")
    for service in services:
        resource = project
        try:
            metadata = service.get("metadata") if isinstance(service, dict) else None
            if not isinstance(metadata, dict):
                raise ReadError("Missing service metadata.")
            region, name = _service_id(metadata)
            resource = f"projects/{project}/locations/{region}/services/{name}"
            evidence = _evidence(project, region, name, metadata.get("annotations", {}))
        except ReadError as exc:
            result.error(resource, str(exc))
            continue
        result.checked += 1
        if evidence:
            finding_id = f"{RULE}:{resource}"
            result.findings.append(
                {
                    "id": finding_id,
                    "intentional": finding_id in intentional_ids,
                    "provider": "gcp",
                    "resource": resource,
                    "severity": "info",
                    "evidence": evidence,
                    "next_step": NEXT_STEP,
                }
            )
    return result.report()
