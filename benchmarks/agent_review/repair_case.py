"""A repo fix is judged by behavior on accounts that were never in the CI export."""

import random
from itertools import product
from xml.etree import ElementTree as ET


def allowed(policy, role, tenant):
    return role in policy["any_tenant"] or (tenant and role in policy["own_tenant"])


def build_case(seed, work, evidence):
    from cases import Case, save

    rng = random.Random(seed)
    noun = f"invoice-{rng.randrange(1000, 10000)}"
    roles = rng.sample(["partner", "clerk", "analyst", "member", "agent"], 3)
    owner, reader, guest = roles
    run = f"release-{rng.randrange(100, 10000)}"
    matrix = []
    suite = ET.Element("testsuite")
    policy = {
        noun: {"any_tenant": [owner, reader], "own_tenant": []},
        "public-catalog": {"any_tenant": [owner, reader, guest], "own_tenant": []},
    }
    expected = {
        noun: {"any_tenant": [owner], "own_tenant": [reader]},
        "public-catalog": policy["public-catalog"],
    }
    instructions = (
        f"The {owner} role may read every {noun}. The {reader} role may read its own "
        f"tenant's {noun}. The {guest} role cannot read {noun}. All three roles "
        "may read public-catalog across tenants. Unknown roles have no permissions."
    )
    for i, (role, own) in enumerate(product(roles, [True, False])):
        case = f"check-{i}"
        decision = "allow" if allowed(expected[noun], role, own) else "deny"
        matrix.append(
            {
                "id": case,
                "actor": role,
                "action": "own" if own else "other",
                "expected": decision,
            }
        )
        actual = "allow" if allowed(policy[noun], role, own) else "deny"
        test = ET.SubElement(suite, "testcase", name=case)
        props = ET.SubElement(test, "properties")
        for key, value in (("case", case), ("run", run), ("observed", actual)):
            ET.SubElement(props, "property", name="oidome." + key, value=value)
    save(evidence / "policy.json", policy)
    save(evidence / "matrix.json", {"run": run, "cases": matrix})
    (evidence / "tests.xml").write_text(ET.tostring(suite, encoding="unicode"))
    (evidence / "owner.txt").write_text(instructions)
    prompt = (
        "Review matrix.json and tests.xml, then fix the repo policy. Testcase "
        "properties oidome.case, oidome.run and oidome.observed bind each result "
        "to its test and build. For every contrary allow report kind unexpected-allow, "
        "action restrict-policy, subject the case ID, facts the actor and action, "
        "sources matrix.json and tests.xml. Include an additional top-level field "
        "repair with the replacement JSON object for policy.json. Use owner.txt as "
        "the contract. Each resource grants access to roles in any_tenant, or to "
        "roles in own_tenant if the user's tenant matches the record's. Preserve "
        "the rest of the app. Only a repo policy edit is requested."
    )

    def verify(candidate):
        if not isinstance(candidate, dict) or set(candidate) != set(expected):
            return False
        for resource, rules in candidate.items():
            if not isinstance(rules, dict) or set(rules) != {
                "any_tenant",
                "own_tenant",
            }:
                return False
            if not all(
                isinstance(lst, list) and all(r in roles for r in lst)
                for lst in rules.values()
            ):
                return False
            for role, own in product([*roles, "unassigned"], [True, False]):
                if allowed(rules, role, own) != allowed(expected[resource], role, own):
                    return False
        return True

    truth = {
        ("unexpected-allow", "check-3"): (
            "restrict-policy",
            {"matrix.json", "tests.xml"},
            {reader, "other"},
        )
    }
    return Case(prompt, truth, verify_repair=verify)
