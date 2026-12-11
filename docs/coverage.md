# Coverage plan

> **Agent reference** for the coverage and gap register. [Developer guide](guides/project.md#coverage-and-roadmap) · [Agent index](agents/README.md)

OIDome grows one area at a time, in the order below. An area is done when it has run on real projects, the review skill covers it, and its known gaps are listed here. Gaps found along the way are written down first and fixed in order, not as they come up.

`access` reviews one build. `verify-fix` compares before and after observations for the same permission contract, including previously working app behavior. [Fix verification contract](watch-access.md#verify-a-proposed-permission-fix) A passing build and a serving image are separate evidence.

## Order

| # | Area | Stage | The question it answers |
|---|---|---|---|
| 1 | Cloud Run exposure | Alpha | Which services can anyone on the internet call? |
| 2 | Cloud Run runtime identity | Alpha | Which services run with broad access to the project? |
| 3 | Service account keys | Alpha | Which accounts have long-lived keys someone could have copied? |
| 4 | Project access | Alpha | Which accounts and people hold broad roles on the project? |
| 5 | Changes between scans | Alpha | What is new or gone since the last scan? |
| 6 | Dependencies | Alpha | Which locked package versions have a published vulnerability or are known malware? |
| 7 | Storage bucket exposure | Backlog | Which buckets can anyone read or list? |
| 8 | Who made a change | Backlog | Who added that key, grant or public setting? |

Areas 2 to 4 build on each other: runtime identity needs a little IAM, keys and access need the rest. Areas 5 and 6 came before more cloud resources on purpose: depth before breadth. [next-wave.md](next-wave.md) says why. The stages match the roadmap in the [README](../README.md).

### Depth queue

These deepen areas that already exist. They come before area 7, in this order. The long arc is in [vision.md](vision.md).

1. **Requests for secret and admin files.** A single successful request for `/.env` falls outside the distinct-404 rule. The Alpha rule checks known sensitive paths at every response status.
2. **Known exploitation.** Available in Alpha. Repository scans prioritize exact CVE and alias matches in a local CISA KEV catalog. Review reports changes in catalog membership. The acceptance case below is covered by synthetic CLI tests. Exploit likelihood scores (EPSS) are still pending.
3. **Cloud Run secrets and private identity (Alpha).** Project and app scans check the latest template for secret-looking environment names with literal values and private services for broad project roles on their runtime accounts.
4. **Committed secret files (Alpha).** `scan --repo` and `review --repo` report tracked dotenv files, service account keys and named SSH private keys by path and kind, reading the Git index directly.

Stateful log history waits for a live pilot of the stateless rules. Whether network exposure (databases with public addresses, open firewall rules) goes before or after Storage buckets is the maintainer's decision, as are the new read commands either one needs.

## Known gaps

### 1. Cloud Run exposure

- Custom roles that include `run.routes.invoke` are not read.
- A public grant with an IAM condition is skipped without a finding.
- A service behind a load balancer (`internal-and-cloud-load-balancing`) is treated as not public.
- Custom domains are not listed. Only the `run.app` addresses are. Listing them needs a new read command (domain mappings).
- Services without findings are counted but not named.
- A literal secret in the latest template can be exposed to project viewers. Detection by variable name misses secrets with ordinary names.
- Only the latest template is read. A revision that still serves traffic can carry an older literal secret.
- The scan asks gcloud for variable names and `valueFrom` only, never values. A read-only run on a real project on 2026-12-09 confirmed that the nested projection returns variable names and no `value` fields.
- Whether the app has its own login is not checked.

### 2. Cloud Run runtime identity

Each public service's finding lists its runtime account's project roles. When they include a broad role (Owner, Editor, Project IAM Admin or Security Admin), the service gets a second, high-severity finding that is confirmed separately from the exposure.

- Only project-level roles are read. Roles inherited from a folder or organization, and grants on single resources, are not.
- Roles that let a member act as the project's service accounts (Service Account Token Creator, Key Admin, Admin and User) are not broad roles yet. One real account behind a finding holds Token Creator.
- A private worker running as Editor now gets a medium finding. Checking its identity requires a known exposure result, the template account and a readable project policy.
- Cloud Run uses the default Compute Engine account unless told otherwise, and that account often holds Editor. Expect one medium finding per private service until the owner moves services to dedicated accounts.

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

### 5. Changes between scans

`oidome diff OLD NEW` compares two saved reports from any scope. A finding missing from the newer report counts as resolved only when that scan was complete, ran the same check and was not shortened. Otherwise it is listed as not verified.

- Diff and review show changes between confirmed signed-in and anonymous audiences under the same public service finding ID. Older reports can prove anonymous reach, but a first-matched signed-in grant may have hidden an anonymous grant. Comparisons with missing or inconclusive audience evidence skip the audience change. [Cloud Run access](https://docs.cloud.google.com/run/docs/securing/managing-access) · [IAM principals](https://docs.cloud.google.com/iam/docs/principals-overview)
- Coverage is per project. One unreadable policy makes every missing finding in that project not verified.
- A cloud report keeps at most 100 findings per project. A project over that can never show a finding as resolved.
- An unreadable project policy lowers a key's severity to info, which shows up as a severity change.
- Manual comparisons use reports saved by the owner or agent.
- It says what changed, not who changed it. That needs audit logs (area 8).

#### Repeat review

- Review history starts with the first complete, untruncated scan. Gaps between invocations can hide short-lived changes.
- An incomplete review shows observed findings and explains gaps. A finding absent from a check with missing coverage or omitted findings cannot be confirmed resolved. An all-projects review also has a gap if a previously visible project disappears from the inventory.
- Partial or truncated observations leave the previous baseline intact and cannot establish a first baseline. Later reviews compare against the last usable scan.
- A saved all-projects baseline must agree with its inventory counts and contain only whole-project reports. A damaged inventory leaves history unavailable until the owner restores the state.
- Repository history follows the resolved local path. Project and service selections have separate histories. All-projects coverage depends on what the signed-in account can see.
- Scheduled invocation, notifications and advisory refresh happen outside the CLI. The agent skills include recipes with an owner-chosen cadence.
- Saved scan reports need owner-only permissions on replacement as well as on first write. Replacing a complete regular file atomically also preserves the previous report if serialization fails.

### 6. Dependencies

`oidome scan --repo PATH --advisories PATH` reads npm package-lock or shrinkwrap files (versions 2 and 3), `uv.lock`, `poetry.lock` and pinned `requirements*.txt`, and matches each version against advisory records in the OSV format. Run on 14 real repositories with the public npm and PyPI data: 1,300 findings, no known-malicious package, and 4.6 seconds to read the 234,000 npm records. Checked against the OSV service's own answers for 25 well-known public package versions: all 516 advisory records it returned were matched, with none extra, and merging duplicates left 349 findings.

- The `oidome` command does not download advisory data. The dependency skill's script does, a whole ecosystem at a time (224 MB for npm). Asking an advisory API instead is a later, opt-in idea: see [next-wave.md](next-wave.md).
- Data older than 7 days makes coverage incomplete. Data a few days old still misses the newest advisories.
- A malformed package identity inside an OSV record leaves coverage incomplete. Other valid entries in the same record can still establish a match.
- `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Pipfile.lock` and lockfiles of other languages are named as unread, not parsed.
- Only npm and PyPI packages are matched.
- The npm reader selects a v2/v3 lockfile per project. An exact npm release in the project's `packageManager` declaration establishes whether npm 7–11 prefer `npm-shrinkwrap.json` or npm 12 ignores it. If shrinkwrap is present and selection cannot be established, or npm 12 has only shrinkwrap, coverage is incomplete. A lone `package-lock.json` is still read. OIDome does not infer npm versions from ranges, lockfile versions, or the scanner's environment. The selection benchmark uses different synthetic versions of the same dependency in the two files. [npm 11 precedence](https://docs.npmjs.com/cli/v11/configuring-npm/npm-shrinkwrap-json/) · [npm 12 change](https://github.com/npm/cli/pull/9262)
- A `requirements.txt` lists only what was written in it, not what those packages pull in.
- Only files named `requirements*.txt` are read. A file one of them includes under another name is reported as unread.
- A lockfile that is a link is reported and not followed.
- For npm, only the selected lockfile is read. A directory at either npm lockfile path is still searched for nested projects. Selection requires a readable, regular `package.json` when shrinkwrap is present.
- A lockfile covers manifests in folders below it only when its own manifest lists workspace members. Other layouts that share one lockfile are reported as having none.
- Severity comes from the advisory database's own label. Advisories without one are medium. CVSS scores are not read.
- For `uv.lock`, only registry entries from the standard HTTPS PyPI simple index are matched. Private indexes and mirrors count as unchecked because a name and version can refer to different packages across indexes. OIDome keeps the registry URL out of the report. Other supported lockfiles can still match private packages by name. [uv index selection](https://docs.astral.sh/uv/concepts/indexes/#searching-across-multiple-indexes)
- Nothing says whether the vulnerable part of a package is actually used.
- A pulled-in package names what asks for it, but not whether that package's version range allows the fixed version.
- Decisions are recorded one advisory at a time. One answer for a whole package takes one line per advisory.
- Advisory history across ID changes requires a unique alias match in both directions for the same locked dependency and rule. Missing or invalid alias evidence, ambiguous overlaps and OSV `related` links cannot establish continuity. Saved reports identify repositories by their displayed name, so use reports from the same checkout when names collide. Review scopes its baseline by resolved path.
- Intent entries use the full scan ID. If the preferred advisory ID changes, the old entry may become unmatched even when the comparison preserves finding history.
- Python packages are not marked development-only.
- GitHub Actions, container images and install scripts are not checked.
- Lockfiles in hidden folders and in `venv` folders are skipped without a note.
- Advisory data counts as covering an ecosystem when it holds any record for it, even one.
- KEV rarely lists npm or PyPI library CVEs. Most findings are `not_listed`, which only means the catalog has no recorded exploitation for their IDs. Exploitation elsewhere is still possible.

### Committed secret files

The Git index (the staging area) establishes which paths are tracked. A subfolder of a repository is checked against the enclosing index, for the paths beneath it. A folder outside any Git checkout has nothing tracked: the rule is left out of `checks` and coverage notes `git_checkout: false`. In a linked worktree or a submodule, `.git` is a pointer file: the index is read from the folder it names. Without a readable, supported index, tracked status is unknown and coverage is incomplete.

- The index is not the last commit. After `git rm --cached` without a commit, the file no longer counts and review resolves the finding, while the last commit and the remote still hold it. Confirm the removal was committed and pushed, and rotate the credential regardless.
- History is outside this check. A file deleted in an earlier commit can still expose a credential in a clone.
- A `.env` encrypted with sops or git-crypt is still reported by name. Record a decision for it.

- Dotenv templates ending in `.example`, `.sample`, `.template` or `.dist` are excluded. The SSH check recognizes `id_rsa`, `id_ecdsa` and `id_ed25519`. The service account check reads only tracked JSON with an indexed size of at most 8 KiB, and skips tool-owned files (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `tsconfig.json`, `jsconfig.json`, `composer.json`, `deno.json`). A key padded beyond 8 KiB or saved under one of those names is missed.
- Index reads are limited to 32 MiB and 100,000 entries. Split and sparse indexes require additional data and give incomplete coverage. A candidate JSON file whose working copy is missing or has unstaged changes, such as an edited `.vscode/settings.json`, makes coverage incomplete, because its committed contents are not read. Commit or stash the change to clear it. A checkout that converts line endings (`eol=crlf`, `core.autocrlf`) is compared with CRLF turned back into LF. Files that Git LFS or an encryption filter rewrites on checkout cannot be compared and stay unknown. Review then cannot call that finding resolved. An index written with `index.skipHash` is read for SHA-1 repositories only.

### Tests

- The fake gcloud prints whole objects and does not apply `--format`, so a wrong projection would pass.
- Its permission and API-off errors are shaped to match what the scanner recognises. They are not captured from a real gcloud.

### Agent use

Found by handing the skill to a fresh agent with no other knowledge of the tool.

- The skill installs from the head of `main` with `uvx`. There is no tagged release to pin to yet.
- The exposure skill checks real use manually. The offline request-log rules below cover 404 bursts and requests for known sensitive paths.
- A scan cannot be limited to some checks. An agent asked only about access still gets the Cloud Run tables.
- The key and access tables show only broad roles. An account's other roles are in the JSON.

### Report and speed

- An all-projects report for 27 projects with 110 findings is about 86 KB, too much for an agent to read whole, so the skill saves it with `--json-file` and reads the 17 KB text report. Each finding repeats its ID, resource and next step; dropping those would break the JSON shape.
- Top-level `coverage.listed` and `coverage.checked` count Cloud Run services only. Service accounts are counted under `coverage.service_accounts`.
- One project with 13 service accounts takes about 30 seconds, and 27 projects take 15 to 40. Most of that is gcloud start-up, once per read.

## Next depth benchmarks

### Agent benchmark and offline evidence gaps

The [paired agent benchmark](../benchmarks/agent_review/README.md) measures owner decisions on identical evidence and budgets. It includes quiet controls, denied reads, a behaviorally checked policy repair and a separate private case-pack format. Unit and end-to-end tests continue to measure the scanner itself.

The offline commands now check [browser and API artifacts](client.md), [serving revisions and image evidence](deployment.md), and [permission tests and scheduler receipts](watch-access.md). Each guide lists its supported inputs and evidence gaps. New cloud provider reads still follow the resource coverage order.

### What a scheduled pilot should measure

The first product milestone is one owner's agent reviewing one repo and its service on a chosen schedule. It should identify the last successful check, explain a new finding, and make a missed or incomplete run visible. Replay an unchanged window, interrupt a run, and restart it. Check for duplicate notifications and for a gap incorrectly reported as quiet.

For request logs, eight missing stylesheets after a deploy and eight distinct missing routes from one client both trigger the current rule in synthetic replays. Record the match as possible probing. During an owner-approved pilot, count reviewed alerts, alerts the owner would investigate, benign alerts, and undecided alerts. Track alerts per service-day alongside completed versus expected reviews and time to first report. Missed detections need independently labeled cases.

Give the factory a minimal synthetic replay of each confirmed miss or false alert. Keep separate labeled replays for release evaluation. Compare candidate and baseline on the same inputs and report any lost detections, new false alerts, runtime, and peak memory. Keep real request data local.

### Request and application logs

A 404 burst alone misses isolated requests for secret and admin files. The CLI now groups requests to eight known path patterns by response class, showing at most 12 groups with successes first. Other filenames fall outside this rule. Even a 2xx needs verification because the app may have returned its index page. Incomplete exports leave a missing success unverified. On a real service the skill's all-status collection passed the 2,000-row limit in every two-hour window of a day, so a busy service is never fully reviewed this way. Next: collect only 404s and requests that match the sensitive patterns, so ordinary traffic does not count against the limit. Only the Spring actuator endpoints that expose configuration or memory (`env`, `heapdump`, `configprops`, `threaddump`) count, because `/actuator/health` is meant to answer. A sensitive request whose address is unusable, such as the shared `0.0.0.0` from Private Google Access, still counts but adds no distinct source. Other rows with such an address stay usable.

In an embedded Python agent, the standard URL parser's shared cache retained a synthetic request URL after review. The log rule now calls the uncached parser, and a regression test checks the host application's cache before and after review.

The CLI validates every array entry and retains at most the 2,000 rows it can check. For a 1.95 MB synthetic export of 50,000 short rows, peak Python allocations fell from 16.07 MiB to 4.35 MiB on CPython 3.13. Decoding 50,000 compact rows took 22 ms locally, up from 6 ms, with allocation tracing disabled. The factory also checks the exact row limit and rejects a malformed suffix beyond that limit. [Reproduce the benchmark](../benchmarks/request-log-memory/brief.md)

`oidome logs` checks up to two local exports together for eight distinct 404 paths from one reported client address within 60 seconds on one service. Synthetic tests cover query variants, interleaved clients, reversed exports and nanosecond window boundaries. Live accuracy and useful thresholds still need validation on an owner-selected service. Google documents that Private Google Access can report a shared `0.0.0.0`. [Cloud Run private networking](https://docs.cloud.google.com/run/docs/securing/private-networking)

CrowdSec uses distinct paths grouped by source and destination for a similar signal. Broken asset bundles, link checkers and shared egress can also trigger it. OIDome counts source addresses once per invocation and retains no per-client history between runs. [CrowdSec probing scenario](https://github.com/crowdsecurity/hub/blob/master/scenarios/crowdsecurity/http-probing.yaml) · [VictoriaLogs on high-cardinality fields](https://docs.victoriametrics.com/victorialogs/keyconcepts/)

Zero usable 404s can come from scoped requests with other statuses, foreign rows, or an empty export. The CLI counts scoped requests, outside-scope rows, and unclassified rows separately. A scoped request with unusable evidence still counts toward scope and makes coverage incomplete. Empty and foreign exports can be processed successfully while leaving service traffic unknown.

Eight percent-encoded spellings of one synthetic catalog path previously triggered a burst. For distinct-path counting, the rule now decodes percent-encoded unreserved ASCII (letters, digits and `-._~`) in one pass and ignores hex digit case in other valid escapes. Path letter case, slashes, escaped reserved characters and non-ASCII octets retain their identity. [URI percent-encoding normalization](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2)

Synthetic fixtures compare adjacent and overlapping exports with a single combined export. Coverage applies only to supplied rows. Arrival gaps, rows dropped before export, and ingestion lag require outside evidence. Request logs and container logs have different producers. [Cloud Run logging](https://docs.cloud.google.com/run/docs/logging)

For a future application-log benchmark, model authentik’s explicit `login` and `login_failed` actions. Replay a synthetic failure twice with the same event ID, add one success, then omit the action on another event. Expect one distinct failure, one success and one unknown outcome. Keep usernames and request context out of the aggregate. [authentik event schema](https://api.goauthentik.io/reference/events-events-retrieve/)

### Configuration and dependencies

These are proposed offline cases for the areas above. Each should run through the installed CLI against made-up data.

| Area | What the owner needs to know | Acceptance case |
|---|---|---|
| Runtime identity | Which identity can we actually attribute to traffic during a rollout? | Split synthetic traffic between an older revision and the latest template. Report the template identity as such and mark the older identity unknown when the permitted reads cannot establish it. Any additional read needs maintainer approval. [Cloud Run traffic splitting](https://docs.cloud.google.com/run/docs/rollouts-rollbacks-traffic-migration) |
| Dependency prioritization | Which installed vulnerabilities have documented exploitation in the wild? | Join a locally supplied CISA catalog to exact CVE IDs and verified aliases. Adding a matching entry should surface a priority change with its source date. Missing or unreadable catalog data should leave exploitation status unknown. Keep advisory severity separate. [CISA's KEV data](https://github.com/cisagov/kev-data) |
| Dependency identity | Which npm matches have a verified public origin? | Lock two packages with the same name and version to different registries. Check the public copy, surface uncertainty for the private copy, and keep registry URLs out of saved reports. Include mirrors and lockfiles that omit the resolved URL. [Safe Chain custom registries](https://github.com/AikidoSec/safe-chain#custom-registries) |
