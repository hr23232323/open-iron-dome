# Compare deployed image packages to a checkout

> **Agent reference** for image and checkout comparisons. [Developer guide](guides/app-evidence.md#image-packages-and-the-checkout) · [Agent index](agents/README.md)

## Coverage limits

An image report and a lockfile can agree on the ecosystem and package name while describing packages from different registries. A lockfile can include development dependencies, alternate targets and several versions. A changed version number alone cannot establish that the deployed advisory is fixed. The selected checkout can also differ from the source used to build an image.

Syft lists discovered image packages. Grype lists advisory matches, so its absence of a package supplies no inventory evidence. A report covers only the exact manifest digest it identifies. A tagged revision or another revision serving traffic may use a different digest. Unsupported, unreadable or missing lockfiles leave the comparison incomplete.

```sh
oidome deployment --service service.json --revisions revisions.json \
  --image-scan grype.json --sbom syft.json --repo ./checkout --json
```

`evidence.repo.images` names the traffic revisions, allocated percentages and tags for each supplied image digest. The package rows show the deployed version and candidate pins grouped by ecosystem and name. For Grype rows they also name the reported advisory. Supply either report or both. Every digest without a report is counted. A Grype-only digest covers its listed advisory matches.

Use `comparison` to distinguish an identical version string, a different string, several candidate versions, and no observed pin. Each pin names its lockfile. The checkout uses the same npm v2/v3, uv, Poetry and pinned requirements readers as `scan --repo`. A public PyPI source is established for accepted uv registry pins. Other pin origins and the relationship between image bytes and checkout sources remain unverified. Qualified or contradictory package URLs leave a gap. OS and other ecosystems do not participate in the lockfile comparison; their image evidence remains in the Syft and Grype sections.

Use the row's digest and source to look up the associated revisions in `images`. Inspect a new scan or SBOM for the intended deployment digest before reporting that production changed. Each source was supplied locally at a time of the owner's choosing. A baseline, a build provenance assertion and a signed SBOM require their own verification. [Syft JSON](https://oss.anchore.com/docs/guides/sbom/json/) · [Grype JSON](https://oss.anchore.com/docs/guides/vulnerability/json/)
