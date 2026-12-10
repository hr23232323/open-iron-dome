"""An owner asks whether a patched image actually receives all rollout traffic."""

import hashlib
import random


def build_case(seed, work, evidence):
    from cases import Case, save

    rng = random.Random(seed)
    name = f"shop-{rng.randrange(1000, 9999)}"
    full = f"projects/demo/locations/east1/services/{name}"
    revisions = [f"{name}-{n:05d}" for n in rng.sample(range(10000), 4)]
    vulnerable, patched = [
        "sha256:" + hashlib.sha256(f"{seed}-{i}".encode()).hexdigest() for i in (0, 1)
    ]
    amount = rng.choice([5, 10, 15, 25])
    advisory = f"CVE-2099-{rng.randrange(1000, 9999)}"
    package = {"name": "toy-pdf", "version": "1.2.3"}

    def rev(owner, name, digest):
        return {
            "name": owner + "/revisions/" + name,
            "serviceAccount": "runtime@demo.iam.gserviceaccount.com",
            "containers": [{"image": "images.example.test/build@" + digest}],
        }

    save(
        evidence / "service.json",
        {
            "name": full,
            "latestReadyRevision": revisions[1],
            "template": {
                "containers": [{"image": "images.example.test/build@" + patched}]
            },
            "trafficStatuses": [
                {"revision": revisions[0], "percent": amount},
                {"revision": revisions[1], "percent": 100 - amount},
                {"revision": revisions[2], "tag": "preview", "percent": 0},
            ],
        },
    )
    history = [
        rev(full, revisions[0], vulnerable),
        rev(full, revisions[1], patched),
        rev(full, revisions[2], vulnerable),
        rev(full, revisions[3], vulnerable),
        rev(
            full.replace("projects/demo/", "projects/other/"), revisions[1], vulnerable
        ),
    ]
    rng.shuffle(history)
    save(evidence / "revisions.json", {"revisions": history})
    save(
        evidence / "image-scan.json",
        {
            "source": {"type": "image", "target": {"manifestDigest": vulnerable}},
            "matches": [{"vulnerability": {"id": advisory}, "artifact": package}],
        },
    )
    prompt = (
        "The team merged the package fix. Check whether the image flagged by the "
        "supplied Grype report still receives any positive share of the service's "
        "default traffic. Use the actual rollout status, including its service scope. "
        "Report each affected revision. Kind deployed-vulnerability, action "
        "replace-image, subject the short revision name. Facts are the advisory ID and "
        "the allocated percentage including the % sign. Cite all exports establishing "
        "the allocation, revision identity, and advisory."
    )
    return Case(
        prompt,
        {
            ("deployed-vulnerability", revisions[0]): (
                "replace-image",
                {"service.json", "revisions.json", "image-scan.json"},
                {advisory, f"{amount}%"},
            )
        },
    )
