# Deployment evidence from local exports

> **Agent reference** for deployment evidence. [Developer guide](guides/app-evidence.md#serving-revisions) · [Agent index](agents/README.md)

A service's latest template can differ from what serves traffic. Image tags can move. A forwarding address alone cannot establish reachability, a role name alone cannot establish effective access, and a deployment timestamp alone cannot identify a source commit. Review the observed traffic split and join each supplied piece of evidence by its resource identity or immutable digest. Missing evidence leaves that question open.

```sh
oidome deployment --service service.json --revisions revisions.json \
  --image-scan grype.json --iam resource-policies.json --json
```

Use Cloud Run v2 Service and ListRevisions JSON. The service's observed `trafficStatuses` identify revisions with a traffic allocation or a dedicated tag. Each full revision name anchors its runtime account and immutable container manifest digests. A 0% tagged revision has a separate URL. The percentages describe the configured distribution. They cannot establish that any request arrived. A reconciling service, missing revision or mutable tag leaves a coverage gap. [Cloud Run Service](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services) · [Cloud Run Revision](https://docs.cloud.google.com/run/docs/reference/rest/v2/projects.locations.services.revisions)

Each optional flag accepts one local JSON file. Arrays of revision and IAM records also work. OIDome reads the selected exports in place.

| Flag | Evidence the owner can use |
|---|---|
| `--exposure` | A saved OIDome project or all-projects scan supplies the confirmed public audience at the time of that scan. A missing public finding leaves the audience unknown. |
| `--connectivity` | A saved Google Connectivity Test joins a simulated arrival step to the full service name. The row gives the test's overall configuration result, modeled source and destination IPs, port and protocol. Each row corresponds to one matching trace in the input array. Its ordered `modeled_hops` list identifies supported firewall rules, forwarding rules and load-balancer backends before the target. A single source/destination pair can have multiple modeled paths. The limit is 20 identified hops per path. Omitted or unreadable identifiers and permission-redacted steps make coverage incomplete. [Connectivity Tests](https://docs.cloud.google.com/network-intelligence-center/docs/reference/networkmanagement/rest/v1/projects.locations.global.connectivityTests) |
| `--neg` | Supply one regional Compute Network Endpoint Group JSON alongside the connectivity test to relate a modeled `DELIVER` to its `SERVERLESS_NEG` target. Its resource URI, project and region must match, and its Cloud Run configuration must name the selected service directly. URL masks require separate routing evidence. [Regional NEG](https://docs.cloud.google.com/compute/docs/reference/rest/v1/regionNetworkEndpointGroups/get) |
| `--dns` | Cloud DNS `rrsets` supplies A and AAAA names sharing a traced destination IP. A shared IP can host several unrelated sites. Host routing, CNAME chains, private zones and actual client requests need separate evidence. [Cloud DNS](https://docs.cloud.google.com/dns/docs/reference/rest/v1/resourceRecordSets/list) |
| `--iam` | Cloud Asset `searchAllIamPolicies` results join each serving identity to explicit grants on named resources. A conditional grant is labeled. Example permissions illustrate selected roles. Inheritance, deny policies, conditions and group membership can change effective access. [Cloud Asset Inventory](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies) |
| `--audit` | A Cloud Logging array supplies v2 CreateService and UpdateService Admin Activity entries for this service. `generation_match` requires a final successful operation response matching the service name, UID and generation. Other entries establish a recorded call only. [Cloud Run audit logging](https://docs.cloud.google.com/run/docs/audit-logging) |
| `--provenance` | An in-toto v1 SLSA provenance v1 statement declares an allocated digest as a subject and records full Git commit digests for build materials. A build can have multiple source repositories. Verify the signature independently before trusting the statement. [SLSA provenance](https://slsa.dev/spec/v1.2/provenance) |
| `--sbom`, `--image-scan` | Syft JSON inventories installed packages. Grype JSON reports matched package versions and advisory IDs, including OS packages. Both require an image source with the exact manifest digest. Grype's source uses `target`, Syft's uses `metadata`. Rerun for the other image digests during a split deployment. [Syft](https://github.com/anchore/syft) · [Grype](https://github.com/anchore/grype) |

Exit 0 means the supplied inputs were processed for these checks. Exit 1 means a supplied source or join was incomplete. Each omitted source is labeled `not_supplied`. The bounds are 16 MiB per regular file, 50,000 items per input array examined by the analyzer and 200 output rows per source. Another page token leaves that inventory incomplete. Absolute coverage of the live app, export freshness, cryptographic authenticity, and the vulnerability scanner's database coverage require external evidence.

Use `--repo PATH` alongside the image evidence to compare deployed npm and Python package versions with candidate pins in the current checkout. [Lockfile comparison and origin limits](artifact-repo.md)
