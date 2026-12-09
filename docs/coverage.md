# Coverage plan

OIDome grows one area at a time, in the order below. An area is done when it has run on real projects, the review skill covers it, and its known gaps are listed here. Gaps found along the way are written down first and fixed in order, not as they come up.

## Order

| # | Area | Stage | The question it answers |
|---|---|---|---|
| 1 | Cloud Run exposure | Alpha | Which services can anyone on the internet call? |
| 2 | Cloud Run runtime identity | Alpha | What could a public service do to the project if it were taken over? |
| 3 | Service account keys | Alpha | Which accounts have long-lived keys someone could have copied? |
| 4 | Project access | Alpha | Which accounts and people hold broad roles on the project? |
| 5 | Storage bucket exposure | Next | Which buckets can anyone read or list? |
| 6 | Recent changes | Backlog | Which keys, grants and public settings changed, and who changed them? |

Areas 2 to 4 build on each other: runtime identity needs a little IAM, keys and access need the rest. The stages match the roadmap in the [README](../README.md).

## Known gaps

### 1. Cloud Run exposure

- Custom roles that include `run.routes.invoke` are not read.
- A public grant with an IAM condition is skipped without a finding.
- A service behind a load balancer (`internal-and-cloud-load-balancing`) is treated as not public.
- Custom domains are not listed. Only the `run.app` addresses are. Listing them needs a new read command (domain mappings).
- Services that were checked and are not public are counted but not named.
- Whether the app has its own login is not checked.

### 2. Cloud Run runtime identity

Each public service's finding lists its runtime account's project roles. When they include a broad role (Owner, Editor, Project IAM Admin or Security Admin), the service gets a second, high-severity finding that is confirmed separately from the exposure.

- Only project-level roles are read. Roles inherited from a folder or organization, and grants on single resources, are not.
- Roles that let a member act as the project's service accounts (Service Account Token Creator, Key Admin, Admin and User) are not broad roles yet. One real account behind a finding holds Token Creator.
- Roles are read only for public services. A private service running as Editor is not reported.

### 3. Service account keys

Each usable user-managed key is a finding with its creation and expiry dates. Severity is high when the key's account holds a broad role on the project.

- Keys are not checked in an app scan (`--service`), because they belong to the project.
- Disabled and expired keys are skipped. Someone with IAM access could re-enable a disabled key.
- Whether a key is still used is not known. Last-use times need the Policy Intelligence API.
- Only project-level roles decide severity, with the same limits as area 2.
- Keys held by people (SSH keys, API keys, HMAC keys) are not covered.

### 4. Project access

Each member that holds a broad role on the project is a finding, whether a person, a group, a domain or a service account.

- Only broad roles count, with the same limit as area 2. People with narrower roles are not listed.
- Only the project's own policy is read. Access inherited from a folder or organization is not shown.
- A grant with an IAM condition is reported like any other.
- The Google APIs service agent is skipped. Other Google service agents (`service-NUMBER@…`) are reported like any account, because their names cannot be told apart from a user's safely.
- Group members are not expanded.
- An owner of many projects confirms each project separately. On a real account that is 27 lines for one person.
- Not checked in an app scan (`--service`).

### Agent use

Found by handing the skill to a fresh agent with no other knowledge of the tool.

- The skill installs from the head of `main` with `uvx`. There is no tagged release to pin to yet.
- The agent has to find real use in request logs itself. The scan reads no logs.
- A scan cannot be limited to some checks. An agent asked only about access still gets the Cloud Run tables.
- The key and access tables show only broad roles. An account's other roles are in the JSON.

### Report and speed

- An all-projects report for 27 projects with 110 findings is about 86 KB, too much for an agent to read whole, so the skill saves it with `--json-file` and reads the 17 KB text report. Each finding repeats its ID, resource and next step; dropping those would break the JSON shape.
- Top-level `coverage.listed` and `coverage.checked` count Cloud Run services only. Service accounts are counted under `coverage.service_accounts`.
- One project with 13 service accounts takes about 30 seconds, and 27 projects take 15 to 40. Most of that is gcloud start-up, once per read.
