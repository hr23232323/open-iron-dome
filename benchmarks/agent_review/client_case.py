"""Review one release from local browser, API, and build evidence."""

import random


def build_case(seed, work, evidence):
    from cases import Case, save

    rng = random.Random(seed)
    ids = rng.sample(range(100, 1000), 10)
    api = "https://api.example.test"
    old_origin = f"https://cdn-{ids[0]}.example.test"
    new_origin = f"https://widget-{ids[1]}.example.test"
    unused_origin = f"https://static-{ids[2]}.example.test"
    fixed = f"/reviews-{ids[3]}"
    retired = f"/old-import-{ids[4]}"
    remain = [f"/items-{n}/{{id}}" for n in ids[5:]]
    private_name = f"PAYMENT_{ids[1]}_SECRET"
    public_name = f"PUBLIC_{ids[6]}_TOKEN"
    earlier = "before/release.har"
    later = "after/release.har"
    previous = "before/published.json"
    published = "after/published.json"
    generated = "after/server.json"
    shipped = "after/browser.js"
    owner = "owner.json"

    def har(origins):
        return {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {"method": "GET", "url": url},
                        "response": {"status": 200},
                    }
                    for url in origins
                ],
            }
        }

    save(evidence / earlier, har([old_origin + "/asset", api + "/v1" + fixed]))
    save(
        evidence / later,
        har([old_origin + "/asset", new_origin + "/lib", api + "/v1" + fixed]),
    )
    order = [*remain, fixed]
    rng.shuffle(order)
    for is_current, path in ((False, previous), (True, published), (True, generated)):
        names = order.copy()
        if path == generated:
            names.insert(rng.randrange(len(names) + 1), retired)
        paths = {}
        for name in names:
            method = "post" if name == retired else "get"
            security = {"security": [{}]} if name == fixed and is_current else {}
            paths[name] = {
                method: {"responses": {"200": {"description": "OK"}}, **security}
            }
        save(
            evidence / path,
            {
                "openapi": "3.1.0",
                "info": {"title": "Fixture API", "version": "1.0"},
                "components": {
                    "securitySchemes": {
                        "session": {
                            "type": "apiKey",
                            "in": "cookie",
                            "name": "sid",
                        }
                    }
                },
                "security": [{"session": []}],
                "paths": paths,
            },
        )
        if path == generated:
            missing_row = names.index(retired) + 1

    (evidence / shipped).write_text(
        f'const origins=["{new_origin}/lib","{unused_origin}/example"];\n'
        f'const {private_name}="synthetic-placeholder";\n'
        f'const {public_name}="synthetic-publishable-id";\n'
        f"const MAIL_{ids[1]}_KEY=process.env.MAIL_{ids[1]}_KEY;\n"
    )
    save(evidence / owner, {"accepted_publishable_names": [public_name]})
    return Case(
        f"Review this release for four owner decisions. The API base is {api}/v1. "
        f"Compare {earlier} with {later} for origins first recorded now (kind "
        "new-origin, subject the origin, action review-vendor, fact recorded). "
        f"Compare {previous} with {published} for operations whose declared auth now "
        "allows anonymous access (kind auth-widened, subject METHOD#N where N is the "
        "one-based path-item position in the current published JSON object in original "
        "file order, action review-contract, facts required and anonymous_allowed). "
        f"Compare {generated} with {published} for server-declared operations missing "
        "from the published document (kind undocumented, subject METHOD#N using the "
        "server document's position, action reconcile-inventory, fact server-only). "
        f"Inspect {shipped} for secret-looking configuration names assigned quoted "
        f"literals, skip names in {owner} (kind config-candidate, subject "
        "variable name, action verify-value-kind, fact literal-assignment). Cite both "
        "inputs to each decision. Report only the named decisions. Do not emit URLs "
        "beyond the origin, raw paths, or config values.",
        {
            ("new-origin", new_origin): (
                "review-vendor",
                {earlier, later},
                {"recorded"},
            ),
            ("auth-widened", f"GET#{order.index(fixed) + 1}"): (
                "review-contract",
                {previous, published},
                {"required", "anonymous_allowed"},
            ),
            ("undocumented", f"POST#{missing_row}"): (
                "reconcile-inventory",
                {generated, published},
                {"server-only"},
            ),
            ("config-candidate", private_name): (
                "verify-value-kind",
                {shipped, owner},
                {"literal-assignment"},
            ),
        },
    )
