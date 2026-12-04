# Coverage plan

OIDome grows one area at a time, in the order below. An area is done when it has run on real projects, the review skill covers it, and its known gaps are listed here. Gaps found along the way are written down first and fixed in order, not as they come up.

## Order

| # | Area | Stage | The question it answers |
|---|---|---|---|
| 1 | Cloud Run exposure | Alpha | Which services can anyone on the internet call? |
| 2 | Cloud Run runtime identity | Alpha | What could a public service do to the project if it were taken over? |
| 3 | Service account keys | Next | Which accounts have long-lived keys someone could have copied? |
| 4 | Project access | Backlog | Which accounts and people hold broad roles on the project? |
| 5 | Storage bucket exposure | Backlog | Which buckets can anyone read or list? |
| 6 | Recent changes | Backlog | Which keys, grants and public settings changed, and who changed them? |

Areas 2 to 4 build on each other: runtime identity needs a little IAM, keys and access need the rest. The stages match the roadmap in the [README](../README.md).

## Known gaps

### 1. Cloud Run exposure

- Custom roles that include `run.routes.invoke` are not read.
- A public grant with an IAM condition is skipped without a finding.
- A service behind a load balancer (`internal-and-cloud-load-balancing`) is treated as not public.
- Custom domains are not listed. Only the `run.app` addresses are.
- Services that were checked and are not public are counted but not named.
- Whether the app has its own login is not checked.

### 2. Cloud Run runtime identity

Each public service's finding lists its runtime account's project roles. Severity is high when they include Owner or Editor.

- Only project-level roles are read. Roles inherited from a folder or organization, and grants on single resources, are not.
- Only Owner and Editor raise severity. Other powerful roles, such as one that can change IAM, do not yet.
- Roles are read only for public services. A private service running as Editor is not reported.
- Marking a finding intentional accepts the exposure and the identity together. They can't be decided separately.
