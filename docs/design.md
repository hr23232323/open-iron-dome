# Design (draft)

> **Agent reference** for the CLI architecture and report semantics. [Developer guide](guides/project.md#design) · [Agent index](agents/README.md)

OIDome is pre-alpha. Scan and diff use versioned reports; the local evidence commands document their own schemas.

## How it fits together

- **The CLI collects facts.** `oidome scan` makes read-only calls, applies the rules and emits findings. Severity is decided in code, so a human, a CI job and an agent all get the same result.
- **Skills handle workflow.** A skill tells the agent how to run the CLI, read the findings and explain them. Skills don't redo what the code already decided.
- **Output stays small.** Agents get compact JSON, not raw API responses. Long lists are cut off with a count of what was left out.

## Findings

Each finding carries:

- a stable id built from the rule and the resource, so two scans can be compared
- a severity
- the provider, the resource and the evidence
- one concrete next step

The payload has a `schema_version` and lists the rules it ran in `checks`. Each finding names its `rule`. One rule is one decision an owner can confirm on its own. Text that comes from the cloud (names, labels, descriptions) is untrusted data and is never treated as instructions.

## Reading two scans together

Each scan reports what each check covered and where it stopped. If listing services succeeds but reading a bucket policy is denied, keep the service findings and report that bucket's exposure as unknown.

An owner can mark a finding as intentional locally. On later scans the same finding stays visible with that decision. Acknowledging a public storefront applies only to that finding. A newly public worker still needs review.

Call an exposure new only if the earlier scan covered it. Otherwise call it first observed. Mark a previous finding resolved only when a later check confirms the exposure is gone. A failed read or a finding omitted from a shortened list leaves its status unknown.

`oidome diff OLD.json NEW.json` applies this to two saved reports. It reads the two files and nothing else, and matches findings by ID. For dependency findings with different IDs, diff and review also accept a one-to-one overlap of validated advisory IDs for the same repository, rule, lockfile, ecosystem, package and version. Intent entries still apply to the exact ID in each scan. A finding missing from the new report is resolved only when the new report shows it looked: the project is there, its coverage is complete, no findings were omitted, the finding's rule is in `checks`, and it was not an app scan. Otherwise it is not verified, with a `reason`. A new finding that the old report did not cover in the same way is marked `first_observed`. A change of severity, intent, confirmed public audience or confirmed KEV membership is listed as changed, and the rest are counted. For Cloud Run exposure findings, `changes.audience` gives the old and new values (`anonymous` or `signed-in`). When both audiences are known, the change is shown even for an intentional finding. It exits 0 when the comparison is conclusive, 1 when either report's coverage is incomplete or a finding is not verified, and 2 when a file is not a readable version 2 report. Both files are untrusted, so the shape is checked first and the text report prints only checked text, 50 rows a group.

## Repeat review

`oidome review --state-dir PATH` runs once with the same scope and intent options as `scan`. The state directory holds one private scan report per resolved repository path, project and service selection, or all-projects scope. The CLI creates the state directory with owner-only permissions and requires the same privacy for an existing directory. Service order and repeated selectors share one baseline. Review can confirm resolutions for the same service selection when its coverage is complete. A per-scope file lock covers reading, scanning and writing. Complete, untruncated reports replace the baseline atomically. An overlap returns an error that the caller can retry. Broken baseline state returns an error and is preserved.

With `--json`, `status` is `baseline`, `unchanged`, `changed` or `incomplete`. The `diff` field is null until there is a usable prior baseline and uses the existing diff format afterward. The `report` field carries the current scan on baseline and incomplete runs and is null otherwise. Human output is silent on unchanged runs. Exit status is 0 for a complete observation, 1 for coverage gaps, truncated findings or loss of visibility into a previously observed project, and 2 for argument or state errors. An all-projects baseline validates its inventory counts and each entry's scope before comparison. Review uses POSIX file locking. The agent skills document how to invoke it from an existing scheduler at the owner's chosen cadence.

## Google Cloud

Google Cloud is the first provider. Other clouds will emit the same findings format.

For Cloud Run, report the ingress setting alongside the evidence for unauthenticated invocation. That evidence can be a disabled Invoker IAM check, or a grant of any predefined role that includes `run.routes.invoke` to `allUsers` or `allAuthenticatedUsers`. The scan records the broadest qualifying audience in `evidence.audience`. Anonymous reach takes precedence over signed-in reach, so redundant grants and equivalent invocation settings leave the audience unchanged. Custom roles are not read. Describe what the platform allows. The app may still require its own login. See Google's [public access](https://docs.cloud.google.com/run/docs/authenticating/public) and [ingress](https://docs.cloud.google.com/run/docs/securing/ingress) guides.

The Cloud Run check uses the signed-in Google Cloud CLI to list services across regions and get service IAM policies. It needs `run.services.list` and `run.services.getIamPolicy`. A project scan also reads the project IAM policy once, which needs `resourcemanager.projects.getIamPolicy`. An app scan reads it once when it finds any selected service. The scanner disables gcloud prompts, usage reporting, update checks and file logging for these calls. It never requests a token itself. Every cloud read goes through one function that refuses any command outside a fixed list of list and get-iam-policy calls.

`gcp.cloud-run.plain-secret-env` reports one medium finding per secret-looking environment name, in any container of the latest template, that lacks a Secret Manager reference. Each name is its own decision: one value may be a token the app sends to browsers by design, another may be unused. The ID ends in `/env/NAME` and `evidence.variable_name` holds the name. Names that are not plain identifiers are skipped. The service list requests only environment names and `valueFrom`.

An app scan filters the service inventory and reads policies only for selected services. An unobserved requested service makes coverage incomplete. Only `--all-projects` runs `gcloud projects list` to discover visible active projects. Its JSON wraps the individual reports in `projects`; top-level coverage counts listed and fully checked projects. A failure in one project leaves other projects' results available. Projects are checked six at a time. Each project is its own quota consumer, and one at a time took two minutes for 27 real projects, longer than many agent tool timeouts.

Each public exposure finding's JSON `context` includes every `run.app` address of the service in `urls`, the last modifier, latest Ready-condition transition time and the service account in the revision template. Missing values are null. The transition time is the timestamp gcloud uses in its “last deployed” column. A traffic split can still serve older revisions. The default Compute Engine account flag identifies the account by its email format. `runtime_account_project_roles` lists that account's project-level roles, at most 20 with broad ones first, or null when the policy could not be read. An unreadable policy keeps the findings and marks coverage incomplete.

Severity is decided in code. A broad role is Owner, Editor, Project IAM Admin or Security Admin: the first two can change almost anything, and the last two can rewrite the project's IAM policy. A public service whose runtime account holds a broad role on the project gets a second finding under `gcp.cloud-run.public-broad-identity`, with severity `high`, because taking over the service then means taking over the project. It has its own ID, so confirming that a service is meant to be public does not also accept how it runs. Exposure findings stay `info`. High findings sort first.

When the exposure check finds no public invocation, the same broad roles produce a medium `gcp.cloud-run.broad-identity` finding. Its evidence names the account and roles and identifies the default Compute Engine account. Use a dedicated runtime account with only the roles the service needs. An inconclusive exposure check leaves identity classification unknown.

A service has two `run.app` addresses, and callers can use either. Reporting only one makes a service look unused when its callers use the other.

An intentional finding carries the owner's recorded reason in `intent_reason`, cut to 200 characters. It is null when no reason was recorded.

A project with the Cloud Run API off is a complete result with no services, because Google deletes Cloud Run resources when the API is disabled. The scanner accepts this only when gcloud's structured error names the Cloud Run API and the scanned project as the consumer. The report sets `coverage.api_enabled` to false.

The report includes up to 100 findings and 100 coverage errors, with separate counts for omitted entries. A failed inventory read leaves the listed count unknown. A warning during discovery marks overall coverage incomplete even when gcloud returns services. The one warning ignored is gcloud's notice that it is impersonating a service account, because it appears on every command and says nothing about the read.

The keys check lists the project's service accounts, then each account's user-managed keys. It needs `iam.serviceAccounts.list` and `iam.serviceAccountKeys.list`. Each usable key is a finding under `gcp.iam.user-managed-key` with `created_at`, `expires_at` (null when it never expires), `account_disabled` and the account's `project_roles`. It is `high` when those roles include a broad role, any predefined admin role (such as Cloud Run Admin), Service Account User or Service Account Token Creator: with any of them, whoever holds the key can deploy code, change resources or act as another account. Disabled and expired keys are skipped. `coverage.service_accounts` counts accounts listed and checked, and is null in an app scan, which leaves keys out.

The access check reports each member that holds a broad role in the project IAM policy, as a finding under `gcp.iam.broad-project-role` with `member`, `member_type` (`user`, `group`, `domain`, `service_account`, `public`, `deleted` or `other`) and `role`. It is `high` for a public member and `info` otherwise. The Google APIs service agent, which Google gives Editor on every project, is skipped. App scans leave it out. `coverage.project_policy_read` is true, false when the read failed, or null when no read was needed.

All checks share one read of the project IAM policy. In the terminal, `--all-projects` lists each member once with a count of projects. gcloud processes are capped at twice the CPU count, up to 16.

`--json-file PATH` saves an indented JSON report, and the default console output is still the text report. Supply a new path or an existing writable regular file in a writable directory. OIDome writes a private temporary file in that directory and replaces the destination when the write succeeds. The saved report is owner-only, including on replacement. A symbolic link or special file as the destination returns exit 2.

## Repository evidence

The dependency check (`scan --repo PATH --advisories PATH`) reads lockfiles and never runs a package manager. Each finding is one advisory against one locked version, and its evidence names up to five installed packages that ask for it (`required_by`): rule `repo.deps.known-vulnerability` or `repo.deps.malicious-package`, `provider: "repo"`, ID `<rule>:<lockfile>/<ecosystem>/<name>@<version>/<advisory>`. Records that databases publish for the same bug are merged through their aliases and named by the CVE when there is one. Severity is `high`, `medium` or `low` from the database's label, and `high` for malware. A repository report has `repo` in place of `project`, and its coverage lists the lockfiles read, the package count and the age of the advisory data. Anything unread makes coverage incomplete: an unsupported lockfile, a manifest without a lockfile, an unpinned requirement, an ecosystem with no advisory records. Lockfile and advisory text is untrusted and is validated or cleaned before it is reported. A repository is untrusted too: links, pipes and files that are too large or too deeply nested are named in coverage and not read.

Advisory data goes stale: when an ecosystem's newest record is older than `--max-advisory-age` days (default 7), coverage is incomplete. The command never downloads the data. The dependency skill's `refresh-advisories.sh` does.

The refresh script also saves CISA’s Known Exploited Vulnerabilities catalog as `cisa-kev.json` in the advisory folder. The scan joins catalog CVEs to the IDs and validated aliases of OSV records that actually matched the locked version. OSV `related` links do not participate. A match sets `evidence.exploitation.status` to `known` and records the earliest matching `kev_date_added`. Known findings sort first, and the text table marks their package rows with `[KEV]`. Advisory severity still describes the impact.

Coverage dates KEV by its `dateReleased`. A missing catalog leaves status `unknown` and adds a coverage note. A supplied catalog that is unreadable, malformed or older than `--max-advisory-age` also makes coverage incomplete. With usable data, a malicious-package finding without a CVE is `not_applicable`. KEV rarely lists npm or PyPI library CVEs, so most vulnerabilities are `not_listed`. That status only describes the catalog’s records and gives no assurance of safety.

Diff and review record the old and new statuses in `changes.exploitation` when a finding moves between `not_listed` and `known`. An older report without this evidence, or a scan without usable KEV data, cannot establish a change.

`repo.secret-file` reads Git index versions 2–4 directly, without invoking Git. A tracked dotenv file, named SSH private key or service account JSON produces one high finding per path. For tracked JSON whose indexed size is at most 8 KiB (a real key is about 2.3 KB), except tool-owned files such as `package.json` and `tsconfig.json`, the scanner checks for an object with `type` equal to `service_account` and a `private_key` field. It reads the working copy only when its Git blob ID matches the index, and never reads Git's object store. Only the cleaned path and the kind enter the report. It reads the enclosing repository's index for a subfolder and leaves the rule out of `checks` outside any Git checkout. An unsupported or unreadable index, or an unverifiable candidate, makes coverage incomplete. The index is the staging area, so a staged removal already counts as gone. The existing intent, diff and review rules apply to the path ID.

Every report has `scanned_at`. `diff` uses it to refuse two reports given in the wrong order.

## Running before a PyPI release

Agents and people can run the CLI straight from GitHub with `uvx --from git+https://github.com/hr23232323/open-iron-dome oidome`. Skills should pin a tag or commit once releases exist.

## Offline app evidence

The `client`, `access`, `verify-fix`, `deployment` and `watch` commands read explicitly supplied files. Each reports coverage for its own evidence and can emit JSON. `verify-fix` compares distinct CI runs and returns success only for an observed correction with complete matching behavior across the supplied matrices. An incomplete comparison retains observations that can be attributed to the selected build, service or interval. The existing scan and diff schemas still describe cloud and repository scans. See the [client](client.md), [deployment](deployment.md) and [CI and scheduler](watch-access.md) input contracts.
