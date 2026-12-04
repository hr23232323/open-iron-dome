"""Run read-only gcloud commands and describe failures without leaking details."""

import json
import os
import re
import shlex
import subprocess
import threading

# Scans fan out across projects and accounts. This caps how many gcloud
# processes run at once, however the callers nest their own pools. Each one is
# a Python process, so the cap follows the machine's size.
_SLOTS = threading.BoundedSemaphore(min(16, 2 * (os.cpu_count() or 4)))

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
        r"""iam\.serviceAccounts\.list|iam\.serviceAccountKeys\.list|"""
        r"""resourcemanager\.projects\.getIamPolicy|"""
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


# The only commands OIDome may run. Each one reads, and none can change a
# resource. Adding a command here is a security decision.
ALLOWED = frozenset(
    {
        ("projects", "list"),
        ("projects", "get-iam-policy"),
        ("run", "services", "list"),
        ("run", "services", "get-iam-policy"),
        ("iam", "service-accounts", "list"),
        ("iam", "service-accounts", "keys", "list"),
    }
)


def read(args, output_format):
    if not any(tuple(args[: len(command)]) == command for command in ALLOWED):
        raise ValueError("Not an allowed read-only gcloud command.")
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
        with _SLOTS:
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
