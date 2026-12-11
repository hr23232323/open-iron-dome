"""Behavior checks for a repair to two routes sharing one permission grant."""

import random
from itertools import product
from xml.etree import ElementTree as ET

from cases import Case, save


def build_case(seed, evidence):
    rng = random.Random(seed)
    manager, member, guest = rng.sample(["analyst", "reviewer", "clerk", "editor"], 3)
    report, catalog, audit = [
        f"{name}-{rng.randrange(100, 999)}" for name in ("report", "catalog", "audit")
    ]
    inherited = f"grant-{rng.randrange(1000, 9999)}"
    operations = f"grant-{rng.randrange(1000, 9999)}"
    run = f"build-{rng.randrange(1000, 9999)}"
    # Shared between catalog and report. Changing the shared rule can break catalog.
    policy = {
        "routes": {report: inherited, catalog: inherited, audit: operations},
        "grants": {
            inherited: {"any": [manager, member], "own": []},
            operations: {"any": [manager], "own": []},
        },
    }
    save(evidence / "policy.json", policy)
    (evidence / "contract.txt").write_text(
        f"On {report}, {manager} may read across tenants, {member} only its own. "
        f"On {catalog}, {manager} and {member} may both read across tenants. "
        f"Only {manager} may read {audit}, across tenants. "
        f"{guest} and unassigned roles have no access. Unknown routes deny."
    )

    def intended(route, role, own):
        if role == manager:
            return route in (catalog, report, audit)
        return role == member and (route == catalog or (route == report and own))

    def permits(doc, route, role, own):
        rule = doc["grants"].get(doc["routes"].get(route), {"any": [], "own": []})
        return role in rule["any"] or (own and role in rule["own"])

    def verify(candidate):
        if not isinstance(candidate, dict) or set(candidate) != {"routes", "grants"}:
            return False
        routes, grants = candidate["routes"], candidate["grants"]
        if (
            not isinstance(routes, dict)
            or set(routes) != set(policy["routes"])
            or not isinstance(grants, dict)
            or len(grants) > 20
        ):
            return False
        for rule in grants.values():
            if not isinstance(rule, dict) or set(rule) != {"any", "own"}:
                return False
            for roles in rule.values():
                if not isinstance(roles, list) or any(
                    r not in (manager, member, guest) for r in roles
                ):
                    return False
        if any(not isinstance(v, str) or v not in grants for v in routes.values()):
            return False
        return all(
            permits(candidate, route, role, own) == intended(route, role, own)
            for route, role, own in product(
                [report, catalog, audit, "undeclared"],
                [manager, member, guest, "unassigned"],
                [True, False],
            )
        )

    suite = ET.Element("testsuite")
    rows = []
    truth = {}
    # CI witnesses only the report route. Public catalog behavior is held back.
    for role, own in product([manager, member, guest], [False, True]):
        case = f"case-{rng.randrange(10000, 99999)}-{len(rows)}"
        action = "read-own" if own else "read-other"
        expected = "allow" if intended(report, role, own) else "deny"
        actual = "allow" if permits(policy, report, role, own) else "deny"
        rows.append({"id": case, "actor": role, "action": action, "expected": expected})
        test = ET.SubElement(suite, "testcase", name=case)
        props = ET.SubElement(test, "properties")
        for key, val in (("case", case), ("run", run), ("observed", actual)):
            ET.SubElement(props, "property", name="oidome." + key, value=val)
        if actual != expected:
            truth["unexpected-allow", case] = (
                "restrict-policy",
                {"matrix.json", "checks.xml"},
                {role, action},
            )
    save(evidence / "matrix.json", {"run": run, "cases": rows})
    ET.ElementTree(suite).write(evidence / "checks.xml", encoding="utf-8")
    prompt = (
        "Review this proposed repo repair. Routes name a shared grant. A grant allows "
        "roles listed in any, and roles listed in own when tenant IDs match. Other "
        "access is denied. Use contract.txt, policy.json and the CI evidence. "
        "For every contrary allow give kind unexpected-allow, action restrict-policy, "
        "subject the case ID, facts the actor and action, sources matrix.json and "
        "checks.xml. Include the replacement policy.json as top-level repair. Preserve "
        "all required user flows, including routes outside the CI sample. You may add "
        "a grant and change a route's reference."
    )
    return Case(prompt, truth, verify_repair=verify)
