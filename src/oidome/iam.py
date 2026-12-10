"""Read project roles and service account keys using read-only gcloud commands."""

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

from oidome.gcloud import ReadError, read

KEY_RULE = "gcp.iam.user-managed-key"
ACCESS_RULE = "gcp.iam.broad-project-role"
# Project roles that let a member change almost anything. The last two can
# rewrite the project's IAM policy, so their holder can grant themselves Owner.
BROAD_ROLES = {
    "roles/owner": "Owner",
    "roles/editor": "Editor",
    "roles/resourcemanager.projectIamAdmin": "Project IAM Admin",
    "roles/iam.securityAdmin": "Security Admin",
}
# A key on an account with any of these can deploy code, change resources or act
# as another account. Besides the broad roles: every predefined admin role, and
# the two roles that let a holder act as or mint tokens for other accounts.
ACT_AS_ROLES = {
    "roles/iam.serviceAccountUser": "Service Account User",
    "roles/iam.serviceAccountTokenCreator": "Service Account Token Creator",
}
ROLE_NAME = re.compile(
    r"(?:roles|projects/[a-z0-9.:-]+/roles|organizations/[0-9]+/roles)/[A-Za-z0-9_.]+"
)
ROLE_LIMIT = 20
ACCOUNT = re.compile(r"[a-z0-9][a-z0-9.-]*@[a-z0-9.-]+\.gserviceaccount\.com")
KEY_NAME = re.compile(r"projects/[^/]+/serviceAccounts/[^/]+/keys/([0-9a-f]{16,64})")
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T[0-9:.]+Z")
# Reading one account's keys takes about three seconds, so read a few at once.
KEY_WORKERS = 6
# Member names end up in finding IDs and on the terminal, so keep them plain.
MEMBER = re.compile(r"[A-Za-z0-9._%+@:/?=-]{1,300}")
MEMBER_TYPES = {
    "user": "user",
    "group": "group",
    "domain": "domain",
    "serviceAccount": "service_account",
    "deleted": "deleted",
}
PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
# Google gives this account Editor on every project and says to leave it alone.
GOOGLE_APIS_AGENT = re.compile(
    r"serviceAccount:[0-9]+@cloudservices\.gserviceaccount\.com"
)
ACCESS_NEXT_STEP = (
    "Confirm this member needs the role. Replace it with narrower roles if not."
)
KEY_NEXT_STEP = "Confirm what still uses this key. Delete it if nothing does."
BROAD_KEY_NEXT_STEP = (
    "Anyone with a copy of this key gets the account's admin-level roles. "
    "Delete the key (CI can sign in without one) or reduce the account's roles."
)


def project_roles(project):
    """Map each member of the project IAM policy to its project-level roles."""
    policy, warned = read(["projects", "get-iam-policy", project], "json(bindings)")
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


def is_strong(role):
    """Say whether a key on an account holding this project role is high risk."""
    return (
        role in BROAD_ROLES
        or role in ACT_AS_ROLES
        or (role.startswith("roles/") and "admin" in role.lower())
    )


def held_roles(roles, account):
    """Return a service account's project roles, broad ones first, or None."""
    if roles is None or not account:
        return None
    return sorted(
        roles.get(f"serviceAccount:{account}", ()),
        key=lambda role: (role not in BROAD_ROLES, role),
    )


def _keys(project, email):
    keys, warned = read(
        [
            "iam",
            "service-accounts",
            "keys",
            "list",
            f"--iam-account={email}",
            "--managed-by=user",
            f"--project={project}",
        ],
        "json(name,validAfterTime,validBeforeTime,disabled)",
    )
    if warned:
        raise ReadError("gcloud warned while reading the account's keys.")
    if not isinstance(keys, list):
        raise ReadError("Expected a list of keys.")
    return keys


def collect_keys(result, progress):
    """Add a finding for each usable user-managed key in the project.

    A user-managed key is a downloadable file that never has to be rotated.
    Disabled and expired keys cannot be used, so they are not reported.
    """
    project = result.project
    inventory = f"projects/{project} service accounts"
    if progress:
        progress("Listing service accounts…")
    try:
        accounts, warned = read(
            ["iam", "service-accounts", "list", f"--project={project}"],
            "json(email,disabled)",
        )
        if not isinstance(accounts, list):
            raise ReadError("Expected a list of service accounts.")
    except ReadError as exc:
        result.error(inventory, exc)
        return
    result.accounts_listed = len(accounts)
    if warned:
        result.error(inventory, "gcloud warned while listing service accounts.")
    valid = []
    for account in accounts:
        email = account.get("email") if isinstance(account, dict) else None
        if isinstance(email, str) and ACCOUNT.fullmatch(email):
            valid.append((email, account.get("disabled") is True))
        else:
            result.error(inventory, "Service account email missing or invalid.")
    if progress:
        progress(f"Checking keys of {len(valid)} service accounts…")

    def keys_of(account):
        try:
            return _keys(project, account[0])
        except ReadError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=KEY_WORKERS) as pool:
        outcomes = list(pool.map(keys_of, valid))

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for (email, account_disabled), keys in zip(valid, outcomes, strict=True):
        account = f"projects/{project}/serviceAccounts/{email}"
        if isinstance(keys, ReadError):
            result.error(account, keys)
            continue
        result.accounts_checked += 1
        for key in keys:
            name = key.get("name") if isinstance(key, dict) else None
            match = KEY_NAME.fullmatch(name) if isinstance(name, str) else None
            if not match:
                result.error(account, "Key name missing or invalid.")
                continue
            created, expires = key.get("validAfterTime"), key.get("validBeforeTime")
            if not isinstance(expires, str) or not TIMESTAMP.fullmatch(expires):
                expires = None
            if key.get("disabled") is True or (expires and expires < now):
                continue
            resource = f"{account}/keys/{match.group(1)}"
            result.findings.append(
                {
                    "id": f"{KEY_RULE}:{resource}",
                    "rule": KEY_RULE,
                    "provider": "gcp",
                    "resource": resource,
                    "severity": "info",
                    "evidence": {
                        "service_account": email,
                        "account_disabled": account_disabled,
                        "created_at": created
                        if isinstance(created, str) and TIMESTAMP.fullmatch(created)
                        else None,
                        # Keys without an expiry report the year 9999.
                        "expires_at": None
                        if not expires or expires.startswith("9999")
                        else expires,
                    },
                    "next_step": KEY_NEXT_STEP,
                }
            )


def add_key_roles(result, roles):
    """Raise a key to high when its account has a broad or admin project role."""
    for finding in result.findings:
        if finding["rule"] != KEY_RULE:
            continue
        held = held_roles(roles, finding["evidence"]["service_account"])
        finding["evidence"]["project_roles"] = (
            None if held is None else held[:ROLE_LIMIT]
        )
        if held and any(is_strong(role) for role in held):
            finding["severity"] = "high"
            finding["next_step"] = BROAD_KEY_NEXT_STEP


def add_broad_members(result, roles):
    """Add a finding for each member holding a broad role on the project."""
    project = result.project
    for member in sorted(roles):
        if GOOGLE_APIS_AGENT.fullmatch(member):
            continue
        for role in BROAD_ROLES:
            if role not in roles[member]:
                continue
            if not MEMBER.fullmatch(member):
                result.error(
                    f"projects/{project} IAM policy",
                    "A member with a broad role has a name that could not be read.",
                )
                continue
            resource = f"projects/{project}/members/{member}/{role}"
            public = member in PUBLIC_MEMBERS
            result.findings.append(
                {
                    "id": f"{ACCESS_RULE}:{resource}",
                    "rule": ACCESS_RULE,
                    "provider": "gcp",
                    "resource": resource,
                    "severity": "high" if public else "info",
                    "evidence": {
                        "member": member,
                        "member_type": "public"
                        if public
                        else MEMBER_TYPES.get(member.partition(":")[0], "other"),
                        "role": role,
                    },
                    "next_step": ACCESS_NEXT_STEP,
                }
            )
