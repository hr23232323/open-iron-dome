"""Build a made-up Google Cloud and scan it with the real CLI in a subprocess.

    cloud = FakeCloud(tmp_path)
    shop = cloud.project("demo-shop")
    shop.service("web", public=True)
    result = cloud.scan("--project", "demo-shop", "--json")

Each scan writes the cloud to a JSON file and runs `python -m oidome` with
tests/fake_gcloud first on PATH, so the CLI talks to the fake and never to a
real gcloud. Change the cloud and scan again to see what the scanner notices.
Everything here is invented. Never copy real names or real output into a test.
"""

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

FAKE_GCLOUD_DIR = Path(__file__).parent / "fake_gcloud"
REGION = "us-central1"
PUBLIC_INVOKER = ("roles/run.invoker", "allUsers")
# The permission each project read needs, as the real error message names it.
PERMISSIONS = {
    "projects get-iam-policy": "resourcemanager.projects.getIamPolicy",
    "run services list": "run.services.list",
    "run services get-iam-policy": "run.services.getIamPolicy",
    "iam service-accounts list": "iam.serviceAccounts.list",
    "iam service-accounts keys list": "iam.serviceAccountKeys.list",
}


def _grant(bindings, role, member):
    for binding in bindings:
        if binding["role"] == role:
            if member not in binding["members"]:
                binding["members"].append(member)
            return
    bindings.append({"role": role, "members": [member]})


def _revoke(bindings, role, member):
    for binding in bindings:
        if binding["role"] == role and member in binding["members"]:
            binding["members"].remove(member)
    bindings[:] = [binding for binding in bindings if binding["members"]]


@dataclass
class ScanResult:
    exit_code: int
    stdout: str
    stderr: str
    # The parsed report when --json was passed, otherwise None.
    report: dict | None
    # The arguments of every gcloud invocation the scan made.
    log: list

    @property
    def findings(self):
        reports = self.report.get("projects", [self.report])
        return [finding for report in reports for finding in report["findings"]]

    @property
    def finding_ids(self):
        return {finding["id"] for finding in self.findings}

    @property
    def severities(self):
        return {finding["id"]: finding["severity"] for finding in self.findings}

    def project(self, project_id):
        """One project's report from an --all-projects scan."""
        return next(
            report
            for report in self.report["projects"]
            if report["project"] == project_id
        )


class Project:
    def __init__(self, cloud, project_id, number, active):
        self.keys_made = 0
        self.cloud = cloud
        self.id = project_id
        self.number = number
        self.default_compute_account = f"{number}-compute@developer.gserviceaccount.com"
        # This is the shape tests/fake_gcloud/gcloud reads.
        self.data = {
            "number": number,
            "lifecycleState": "ACTIVE" if active else "DELETE_REQUESTED",
            "bindings": [],
            "services": [],
            "accounts": [{"email": self.default_compute_account, "disabled": False}],
            "keys": [],
        }

    # Service accounts and their keys

    def account(self, name, disabled=False):
        """Add a service account, unless it is there already. Returns its email."""
        email = f"{name}@{self.id}.iam.gserviceaccount.com"
        if email not in [account["email"] for account in self.data["accounts"]]:
            self.data["accounts"].append({"email": email, "disabled": disabled})
        return email

    def key(self, account_name, created="2025-01-15T09:00:00Z", expires=None):
        """Add a user-managed key. Keep what this returns to change the key later."""
        email = self.account(account_name)
        # A real key ID is never reused, even after the key is deleted.
        self.keys_made += 1
        seed = f"{email}#{self.keys_made}".encode()
        key = {
            "account": email,
            "id": hashlib.sha1(seed).hexdigest(),
            "created": created,
            "expires": expires,
            "disabled": False,
        }
        self.data["keys"].append(key)
        return key

    def remove_key(self, key):
        self.data["keys"].remove(key)

    def disable_key(self, key):
        key["disabled"] = True

    # Cloud Run services

    def service(
        self, name, public=False, account=None, region=REGION, ingress="all", env=()
    ):
        self.data["services"].append(
            {
                "name": name,
                "region": region,
                "account": account or self.default_compute_account,
                "ingress": ingress,
                "bindings": [],
                "env": list(env),
            }
        )
        if public:
            self.make_public(name, region)

    def _service(self, name, region):
        return next(
            service
            for service in self.data["services"]
            if (service["name"], service["region"]) == (name, region)
        )

    def make_public(self, name, region=REGION):
        _grant(self._service(name, region)["bindings"], *PUBLIC_INVOKER)

    def make_private(self, name, region=REGION):
        _revoke(self._service(name, region)["bindings"], *PUBLIC_INVOKER)

    # Project roles

    def grant(self, role, member):
        _grant(self.data["bindings"], role, member)

    def revoke(self, role, member):
        _revoke(self.data["bindings"], role, member)

    # Reads that go wrong

    def deny(self, command=None, target=None):
        """Refuse a read, such as deny("run services get-iam-policy", "web").

        The target is a service name or an account email. With no command,
        every read in this project is refused.
        """
        for name in [command] if command else PERMISSIONS:
            self.cloud.fault(
                name,
                f"ERROR: (gcloud.{name.replace(' ', '.')}) PERMISSION_DENIED: "
                f"Permission '{PERMISSIONS[name]}' denied on resource "
                f"'projects/{self.id}' (or it may not exist).\n",
                project=self.id,
                target=target,
            )

    def warn(self, command):
        """Let a read answer, but with a warning on stderr."""
        self.cloud.fault(
            command,
            "WARNING: Some regions did not answer. The list may be incomplete.\n",
            exit_code=0,
            project=self.id,
        )

    def turn_off_cloud_run(self):
        # The shape gcloud.py's _api_off_in recognizes as "API not enabled here".
        self.cloud.fault(
            "run",
            "ERROR: (gcloud.run.services.list) PERMISSION_DENIED: Cloud Run Admin "
            f"API has not been used in project {self.id} before or it is disabled.\n"
            "- '@type': type.googleapis.com/google.rpc.ErrorInfo\n"
            "  domain: googleapis.com\n"
            "  metadata:\n"
            f"    consumer: projects/{self.id}\n"
            "    service: run.googleapis.com\n"
            "  reason: SERVICE_DISABLED\n",
            project=self.id,
        )

    # The finding IDs the scanner should report

    def exposure_id(self, name, region=REGION):
        resource = f"projects/{self.id}/locations/{region}/services/{name}"
        return f"gcp.cloud-run.unrestricted-invoker:{resource}"

    def identity_id(self, name, region=REGION):
        resource = f"projects/{self.id}/locations/{region}/services/{name}"
        return f"gcp.cloud-run.public-broad-identity:{resource}"

    def private_identity_id(self, name, region=REGION):
        resource = f"projects/{self.id}/locations/{region}/services/{name}"
        return f"gcp.cloud-run.broad-identity:{resource}"

    def key_id(self, key):
        account = f"projects/{self.id}/serviceAccounts/{key['account']}"
        return f"gcp.iam.user-managed-key:{account}/keys/{key['id']}"

    def access_id(self, role, member):
        return f"gcp.iam.broad-project-role:projects/{self.id}/members/{member}/{role}"


class FakeCloud:
    def __init__(self, tmp_path):
        self.cloud_file = tmp_path / "cloud.json"
        self.log_file = tmp_path / "gcloud.log"
        # The CLI runs here, so its default .oidome/ folder lands in tmp_path.
        self.workdir = tmp_path / "work"
        self.home = tmp_path / "home"
        self.workdir.mkdir()
        self.home.mkdir()
        self.projects = {}
        self.faults = []

    def project(self, project_id, active=True):
        number = str(100000000001 + len(self.projects))
        self.projects[project_id] = Project(self, project_id, number, active)
        return self.projects[project_id]

    def fault(self, command, stderr, exit_code=1, project=None, target=None):
        """Script what gcloud prints on stderr for reads that match.

        A command matches by its leading words, so "run" covers every Cloud Run
        read. Exit code 0 makes it a warning: the read still answers.
        """
        self.faults.append(
            {
                "command": command.split(),
                "project": project,
                "target": target,
                "exit": exit_code,
                "stderr": stderr,
            }
        )

    def record_intent(self, finding_id, reason=None):
        """Add a line to the default intent file, as an owner would."""
        path = self.workdir / ".oidome" / "intent.txt"
        path.parent.mkdir(exist_ok=True)
        line = f"{finding_id}  # {reason}" if reason else finding_id
        with path.open("a", encoding="utf-8") as file:
            file.write(line + "\n")

    def _run(self, command):
        cloud = {
            "projects": {name: item.data for name, item in self.projects.items()},
            "faults": self.faults,
        }
        self.cloud_file.write_text(json.dumps(cloud, indent=2), encoding="utf-8")
        self.log_file.write_text("")
        # A bare environment: no real gcloud on PATH, no real home, no real config.
        env = {
            "PATH": f"{FAKE_GCLOUD_DIR}{os.pathsep}{Path(sys.executable).parent}",
            "HOME": str(self.home),
            "OIDOME_FAKE_CLOUD": str(self.cloud_file),
            "OIDOME_FAKE_LOG": str(self.log_file),
        }
        return subprocess.run(
            command,
            env=env,
            cwd=self.workdir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )

    def _log(self):
        return [json.loads(line) for line in self.log_file.read_text().splitlines()]

    def scan(self, *args):
        """Run `oidome scan` with these arguments against the cloud as it is now."""
        run = self._run([sys.executable, "-m", "oidome", "scan", *args])
        report = None
        if "--json" in args:
            try:
                report = json.loads(run.stdout)
            except ValueError:
                raise AssertionError(
                    f"oidome did not print JSON.\n{run.stdout}\n{run.stderr}"
                ) from None
        return ScanResult(run.returncode, run.stdout, run.stderr, report, self._log())

    def diff(self, older, newer):
        """Run `oidome diff --json` on two reports saved in the working folder."""
        run = self._run(
            [sys.executable, "-m", "oidome", "diff", older, newer, "--json"]
        )
        return run.returncode, json.loads(run.stdout)

    def gcloud(self, *args):
        """Run the fake gcloud directly, to test the fake itself."""
        run = self._run([str(FAKE_GCLOUD_DIR / "gcloud"), *args])
        return ScanResult(run.returncode, run.stdout, run.stderr, None, self._log())
