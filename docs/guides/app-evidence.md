# Review app evidence

> **For developers** with CI reports, browser captures or deployment exports on hand. The [agent index](../agents/README.md) lists the file contracts and limits. [All guides](../README.md)

## Browser and API

Which calls did a session actually make? Compare a browser recording with the API contract for the same origin and prefix.

```sh
oidome client --har session.har --openapi published.json --api-base https://api.example.test/v1
```

Inspect unmatched requests locally. A host mentioned in a bundle, a recorded request, and a server-declared authentication requirement each answer a different question. [Agent reference for bundles, HARs, logs and OpenAPI](../client.md)

## Permission tests

```sh
oidome access --matrix matrix.json --junit junit.xml
```

Define what an actor may do, then record what the backend actually allowed. An `unexpected_allow` means the tested actor got access the policy denies. An `unexpected_deny` can explain a broken customer flow. A skipped case still needs a test. [Agent matrix and JUnit contract](../watch-access.md#check-a-permission-matrix)

## Verify a fix

Compare the two builds after a permission change. A fix can close one tenant boundary and accidentally remove a legitimate permission elsewhere. The report names both changes and counts the controls that kept working. [Runnable before-and-after example](first-run.md) · [Agent verdict and exit contract](../watch-access.md#verify-a-proposed-permission-fix)

| Earlier build | Candidate build | Owner decision |
|---|---|---|
| Allowed a read it should deny | Denies that read | Keep the correction. |
| Allowed a legitimate read | Denies that same read | Restore the working path. |
| Exercised a required check | Skips it | Rerun the check. |

## Serving revisions

Follow the evidence from the service to the exact image.

```text
service traffic → serving revision → image digest → matching image scan
```

```sh
oidome deployment --service service.json --revisions revisions.json --image-scan grype.json
```

Look for an older revision still receiving traffic. A tagged revision with a zero-percent allocation can also have its own URL. The allocation describes configured routing. [Agent reference for network, identity and image joins](../deployment.md)

## Image packages and the checkout

Add `--repo ./checkout` and a digest-matched `--sbom syft.json` or `--image-scan grype.json` to the deployment command. If a vulnerable version is still in the serving image, keep the finding open even when the checkout has a newer pin. [Agent package identity and origin limits](../artifact-repo.md)

## Scheduled reviews

A quiet week is easier to trust when you can account for every scheduled check. Give `oidome watch` the expected scope, UTC interval, cadence and scheduler receipts. A missing slot tells you where to recover evidence. For log jobs, the receipts also need to account for export completeness. [Agent command, receipt examples and exit codes](../watch-access.md#check-a-scheduled-review)
