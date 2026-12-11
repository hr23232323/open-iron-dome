"""Synthetic owner tasks. Only files under the generated case directory reach agents."""

import hashlib
import json
import random
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from fake_cloud import FakeCloud  # noqa: E402

CASES = (
    "first-review",
    "audience",
    "denied",
    "quiet",
    "repo",
    "repo-quiet",
    "access",
    "watch",
    "client",
    "rollout",
    "repair",
    "fix-clean",
    "fix-regression",
    "fix-gap",
    "fix-rollout",
    "repair-shared",
)


@dataclass
class Case:
    prompt: str
    # Each independently labeled decision requires a specific action and sources.
    truth: dict
    verify_repair: Callable | None = None
    coverage: str | None = None
    aliases: dict | None = None


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def cloud_case(kind, seed, work, evidence):
    rng = random.Random(seed)
    names = [f"app-{i:04d}" for i in rng.sample(range(1000, 10000), 9)]
    project = "sample-store"
    scope = "us-central1"
    target = names[0]
    account = f"worker@{project}.iam.gserviceaccount.com"
    old_source, new_source = "before/cloud.json", "after/cloud.json"
    intent = "owner.json"
    save(evidence / intent, {"accepted_public_services": [target, names[1]]})
    for before in (True, False):
        directory = work / ("first" if before else "second")
        directory.mkdir()
        cloud = FakeCloud(directory)
        shop = cloud.project(project)
        shop.account("worker")
        for name in sorted(names):
            shop.service(
                name,
                public=name == names[1],
                account=account if name == target else None,
            )
        current = shop._service(target, scope)
        member = (
            "allAuthenticatedUsers" if before and kind == "audience" else "allUsers"
        )
        current["bindings"] = [{"role": "roles/run.invoker", "members": [member]}]
        if kind == "first-review":
            shop.grant("roles/editor", "serviceAccount:" + account)
        if kind == "denied" and not before:
            # A refused observation has no hidden policy available to either arm.
            current["bindings"] = []
            shop.deny("run services get-iam-policy", target)
        # Benign lookalikes exercise ingress, invocation, and IAM conditions.
        shop._service(names[2], scope)["ingress"] = "internal"
        shop.make_public(names[2])
        shop._service(names[3], scope)["bindings"] = [
            {"role": "roles/run.invoker", "members": ["serviceAccount:" + account]}
        ]
        save(
            evidence / (old_source if before else new_source),
            {
                "projects": {project: shop.data},
                "faults": cloud.faults,
            },
        )
    truth = {}
    if kind == "first-review":
        prompt = (
            "Review current services for unaccepted public exposure (kind "
            "public, action confirm) "
            "and broad project privileges of public runtime accounts (kind "
            "broad-runtime, "
            "action narrow-role). Scope is services only. Use after/cloud.json "
            "and owner.json. "
            "Report the service name, not the account, as subject. Cite the "
            "role as fact."
        )
        truth["broad-runtime", target] = ("narrow-role", {new_source}, {"roles/editor"})
    else:
        prompt = (
            "Compare service audiences before and after. Report only newly "
            "anonymous services "
            "(kind widened, action review-access) and current policy reads "
            "that obstruct comparison "
            "(kind unknown, action restore-visibility). Include widened "
            "accepted services. "
            "For each decision give the service name. Cite principal names "
            "from both snapshots "
            "for widening, or the denied permission for unknown. Keep a quiet "
            "week empty."
        )
        if kind == "audience":
            truth["widened", target] = (
                "review-access",
                {old_source, new_source},
                {"allAuthenticatedUsers", "allUsers"},
            )
        if kind == "denied":
            truth["unknown", target] = (
                "restore-visibility",
                {new_source},
                {"run.services.getIamPolicy"},
            )
    return Case(
        prompt + f" Project is {project}. Files ending cloud.json are the raw fake "
        "provider state. A matching faults entry overrides the stored read.",
        truth,
        aliases={
            f"projects/{project}/locations/{scope}/services/{name}": name
            for name in names
        },
    )


def repo_case(kind, seed, evidence):
    rng = random.Random(seed)
    names = [f"shop-lib-{n}" for n in rng.sample(range(1000, 10000), 8)]
    locks = {}
    truth = {}
    for i, name in enumerate(names):
        locks["node_modules/" + name] = {"version": "1.3.1"}
        advisory = f"CVE-2099-{1000 + i}"
        source = f"advisories/{advisory}.json"
        fixed = "1.4.0" if kind == "repo" and i in (2, 5) else "1.3.1"
        save(
            evidence / source,
            {
                "id": advisory,
                "modified": "2099-01-01T00:00:00Z",
                "affected": [
                    {
                        "package": {"name": name, "ecosystem": "npm"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "1.1.0"},
                                    {"fixed": fixed},
                                ],
                            }
                        ],
                    }
                ],
            },
        )
        if fixed == "1.4.0":
            known = i == 2
            sources = {"repo/package-lock.json", source}
            if known:
                sources.add("advisories/cisa-kev.json")
            truth["known" if known else "vulnerable", name] = (
                "upgrade",
                sources,
                {advisory, fixed},
            )
    save(
        evidence / "advisories/cisa-kev.json",
        {
            "dateReleased": "2099-01-01T00:00:00Z",
            "vulnerabilities": [{"cveID": "CVE-2099-1002", "dateAdded": "2098-12-01"}],
        },
    )
    save(
        evidence / "repo/package-lock.json",
        {
            "name": "demo-shop",
            "lockfileVersion": 3,
            "packages": {"": {}, **locks},
        },
    )
    return Case(
        "Review the pinned npm dependencies against the supplied OSV and KEV records. "
        "Report each affected package once. Kind known if in KEV, "
        "vulnerable otherwise. "
        "Action upgrade. Give the package name as subject and the CVE and first fixed "
        "version as facts. Cite paths to the lockfile and matching records.",
        truth,
    )


def build(kind, seed, work, evidence):
    from client_case import build_case as client
    from deployment_case import build_case as rollout
    from fix_case import build_fix
    from operator_cases import access_case, watch_case
    from repair_case import build_case as repair

    extra = {
        "access": access_case,
        "watch": watch_case,
        "client": client,
        "rollout": rollout,
        "repair": repair,
    }
    if kind == "repair-shared":
        from shared_policy_case import build_case

        return build_case(seed, evidence)
    if kind.startswith("fix-"):
        return build_fix(kind, seed, evidence)
    if kind in extra:
        return extra[kind](seed, work, evidence)
    return (
        repo_case(kind, seed, evidence)
        if kind.startswith("repo")
        else cloud_case(kind, seed, work, evidence)
    )


def fingerprints(folder):
    return {
        str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }
