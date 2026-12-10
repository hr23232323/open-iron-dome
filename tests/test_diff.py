import copy
import json
import subprocess

import pytest

from oidome import cloud_run, diff, iam, scanner
from oidome.cli import main

CHECKS = [*cloud_run.RULES, iam.KEY_RULE, iam.ACCESS_RULE]
ESCAPE = "\x1b[2J\x1b]0;owned\x07"


def finding(name, rule=cloud_run.RULE, project="example-project", **fields):
    resource = f"projects/{project}/locations/us-central1/services/{name}"
    return {
        "id": f"{rule}:{resource}",
        "rule": rule,
        "provider": "gcp",
        "resource": resource,
        "severity": "info",
        "intentional": False,
        "intent_reason": None,
        "evidence": {"invocation": "Invoker IAM check disabled"},
        "next_step": "Confirm that this service is meant to be public.",
        **fields,
    }


def access(member, project="example-project", **fields):
    resource = f"projects/{project}/members/{member}/roles/owner"
    return finding(
        "unused",
        iam.ACCESS_RULE,
        id=f"{iam.ACCESS_RULE}:{resource}",
        resource=resource,
        evidence={"member": member, "member_type": "user", "role": "roles/owner"},
        **fields,
    )


def report(*findings, project="example-project", status="complete", **fields):
    return {
        "schema_version": 2,
        "project": project,
        "checks": list(CHECKS),
        "coverage": {"status": status},
        "findings": list(findings),
        "findings_omitted": 0,
        **fields,
    }


def all_projects(*reports, status="complete"):
    return {
        "schema_version": 2,
        "scope": "all-projects",
        "checks": list(CHECKS),
        "coverage": {"status": status},
        "projects": list(reports),
    }


def ids(entries):
    return [entry["id"] for entry in entries]


@pytest.fixture(autouse=True)
def no_cloud_reads(monkeypatch):
    def run(*args, **kwargs):
        raise AssertionError("diff must not run any command")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("COLUMNS", "200")


@pytest.fixture
def run_diff(tmp_path, capsys):
    """Save two reports, run the command, and return its exit code and output."""

    def run(old, new, *flags):
        paths = []
        for name, content in (("old.json", old), ("new.json", new)):
            path = tmp_path / name
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(json.dumps(content), encoding="utf-8")
            paths.append(str(path))
        code = main(["diff", *paths, *flags])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return run


def test_findings_are_new_resolved_changed_or_unchanged():
    old = report(
        finding("gone"),
        finding("same"),
        finding("worse"),
        finding("confirmed"),
    )
    new = report(
        finding("same"),
        finding("worse", severity="high"),
        finding("confirmed", intentional=True),
        finding("fresh"),
    )
    result = diff.compare(old, new)
    assert result["schema_version"] == 1
    assert result["kind"] == "diff"
    assert ids(result["new_findings"]) == [finding("fresh")["id"]]
    assert result["new_findings"][0]["first_observed"] is False
    assert ids(result["resolved_findings"]) == [finding("gone")["id"]]
    assert result["not_verified"] == []
    assert result["unchanged"] == 1
    assert result["conclusive"] is True

    confirmed, worse = sorted(result["changed"], key=lambda entry: entry["id"])
    assert confirmed["changes"] == {"intentional": {"old": False, "new": True}}
    # Each entry is the whole finding from the new report, plus its project.
    assert confirmed["intentional"] is True
    assert confirmed["project"] == "example-project"
    assert confirmed["next_step"] == finding("confirmed")["next_step"]
    assert worse["changes"] == {"severity": {"old": "info", "new": "high"}}
    assert worse["severity"] == "high"


def test_both_changes_to_one_finding_are_reported_together():
    old = report(finding("web", severity="high", intentional=True))
    result = diff.compare(old, report(finding("web")))
    assert result["changed"][0]["changes"] == {
        "severity": {"old": "high", "new": "info"},
        "intentional": {"old": True, "new": False},
    }


NARROWER = {
    "project_not_scanned": {"project": "other-project"},
    "coverage_incomplete": {"status": "incomplete"},
    "findings_omitted": {"findings_omitted": 3},
    "check_not_run": {"checks": [iam.KEY_RULE]},
    "app_scan": {"services_requested": ["api"]},
}


@pytest.mark.parametrize("reason", NARROWER)
def test_a_missing_finding_is_not_resolved_without_evidence(reason, run_diff):
    old = report(finding("web"))
    new = report(**NARROWER[reason])
    result = diff.compare(old, new)
    assert result["resolved_findings"] == []
    assert ids(result["not_verified"]) == [finding("web")["id"]]
    assert result["not_verified"][0]["reason"] == reason
    assert result["not_verified"][0]["project"] == "example-project"
    assert result["conclusive"] is False

    code, out, _ = run_diff(old, new)
    assert code == 1
    assert out.startswith("0 new, 0 resolved, 1 not verified, 0 changed, 0 unchanged")
    assert "Resolved" not in out
    row = next(line for line in out.splitlines() if line.startswith("info"))
    assert row.endswith(reason.replace("_", " "))


@pytest.mark.parametrize("reason", NARROWER)
def test_a_finding_the_old_report_did_not_cover_is_first_observed(reason, run_diff):
    old = report(**NARROWER[reason])
    new = report(finding("web"))
    entry = diff.compare(old, new)["new_findings"][0]
    assert entry["first_observed"] is True
    assert entry["reason"] == reason

    _, out, _ = run_diff(old, new)
    assert out.startswith("1 new, 0 resolved, 0 not verified")
    note = f"may not be new: the old report did not cover it ({reason})"
    assert note.replace("_", " ") in " ".join(out.split())


def test_an_app_scan_resolves_nothing_even_for_a_service_it_checked():
    old = report(finding("web"))
    new = report(services_requested=["web"], checks=list(cloud_run.RULES))
    assert diff.compare(old, new)["not_verified"][0]["reason"] == "app_scan"


def test_a_finding_from_an_app_scan_can_be_resolved_by_a_full_scan():
    old = report(finding("web"), services_requested=["web"])
    result = diff.compare(old, report())
    assert ids(result["resolved_findings"]) == [finding("web")["id"]]
    assert result["conclusive"] is True


def test_single_project_report_against_all_projects_in_both_positions():
    here = report(finding("web"), finding("gone"))
    there = report(
        access("user:ada@example.test", project="example-staging"),
        project="example-staging",
    )
    everything = all_projects(report(finding("web"), finding("fresh")), there)

    result = diff.compare(here, everything)
    assert result["old"] == {
        "project": "example-project",
        "coverage_status": "complete",
        "finding_count": 2,
        "findings_omitted": 0,
    }
    assert result["new"] == {
        "scope": "all-projects",
        "projects": 2,
        "coverage_status": "complete",
        "finding_count": 3,
        "findings_omitted": 0,
    }
    assert result["projects_only_in_old"] == []
    assert result["projects_only_in_new"] == ["example-staging"]
    assert ids(result["resolved_findings"]) == [finding("gone")["id"]]
    assert result["unchanged"] == 1
    new = {entry["id"]: entry for entry in result["new_findings"]}
    assert new[finding("fresh")["id"]]["first_observed"] is False
    assert new[there["findings"][0]["id"]]["reason"] == "project_not_scanned"
    assert new[there["findings"][0]["id"]]["project"] == "example-staging"
    assert result["conclusive"] is True

    result = diff.compare(everything, here)
    assert result["projects_only_in_old"] == ["example-staging"]
    assert result["projects_only_in_new"] == []
    assert ids(result["new_findings"]) == [finding("gone")["id"]]
    assert ids(result["resolved_findings"]) == [finding("fresh")["id"]]
    assert ids(result["not_verified"]) == [there["findings"][0]["id"]]
    assert result["not_verified"][0]["reason"] == "project_not_scanned"
    assert result["conclusive"] is False


def test_all_projects_reports_are_compared_project_by_project(run_diff):
    one = report(finding("web", project="one"), project="one")
    two = report(finding("api", project="two"), project="two", status="incomplete")
    old = all_projects(one, report(finding("api", project="two"), project="two"))
    new = all_projects(
        report(project="one"), report(project="two", status="incomplete")
    )
    result = diff.compare(old, new)
    # One project was fully checked. The other was not, so its finding stays open.
    assert ids(result["resolved_findings"]) == [one["findings"][0]["id"]]
    assert ids(result["not_verified"]) == [two["findings"][0]["id"]]
    assert result["new"]["coverage_status"] == "incomplete"

    code, out, _ = run_diff(old, new)
    assert code == 1
    assert "Coverage of the new report is incomplete" in out


def test_a_project_in_only_one_report_is_named(run_diff):
    old = all_projects(report(project="one"), report(project="retired"))
    new = all_projects(report(project="one"), report(project="added"))
    code, out, _ = run_diff(old, new)
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "0 new, 0 resolved, 0 not verified, 0 changed, 0 unchanged"
    assert "Projects only in the old report (1): retired" in lines
    assert "Projects only in the new report (1): added" in lines
    assert "Nothing changed between the two reports." in lines


def test_nothing_changed_is_said_plainly(run_diff):
    same = report(finding("web"), access("user:ada@example.test"))
    code, out, err = run_diff(same, same)
    assert code == 0
    assert out.splitlines() == [
        "0 new, 0 resolved, 0 not verified, 0 changed, 2 unchanged",
        "Nothing changed between the two reports.",
    ]
    assert err == ""


def test_text_report_has_a_summary_line_then_a_table_for_each_group(run_diff):
    key = (
        "projects/example-project/serviceAccounts/"
        "ci@example-project.iam.gserviceaccount.com/keys/0123456789abcdef"
    )
    old = report(
        finding("gone"),
        finding("worse"),
        finding("confirmed"),
        finding("same"),
        finding("unknown", "gcp.example.retired-check"),
    )
    new = report(
        finding("worse", severity="high"),
        finding("confirmed", intentional=True),
        finding("same"),
        access("user:ada@example.test"),
        finding("web", cloud_run.IDENTITY_RULE, severity="high"),
        finding("ci", iam.KEY_RULE, id=f"{iam.KEY_RULE}:{key}"),
    )
    code, out, _ = run_diff(old, new)
    assert code == 1
    lines = [" ".join(line.split()) for line in out.splitlines()]
    assert lines[0] == "3 new, 1 resolved, 1 not verified, 2 changed, 1 unchanged"
    headings = [line for line in lines if line.endswith(")") and "(" in line[:14]]
    assert headings == ["New (3)", "Resolved (1)", "Not verified (1)", "Changed (2)"]
    # High severity first, then the rest in a stable order.
    start = lines.index("New (3)")
    assert lines[start + 4 : start + 8] == [
        "-------- --------------- ---------------------- -------------------------",
        "high example-project public with broad role web (us-central1)",
        "info example-project broad role ada@example.test as Owner",
        "info example-project user-managed key ci, key 01234567",
    ]
    assert "info example-project public service gone (us-central1)" in lines
    # A rule this version does not know is shown by its own name.
    retired = "gcp.example.retired-check unknown (us-central1) check not run"
    assert f"info example-project {retired}" in lines
    service = "example-project public service"
    assert f"high {service} worse (us-central1) severity high, was info" in lines
    assert f"info {service} confirmed (us-central1) now intentional" in lines


def test_text_report_says_when_a_finding_is_no_longer_intentional(run_diff):
    old = report(finding("web", intentional=True))
    _, out, _ = run_diff(old, report(finding("web")))
    assert "no longer intentional" in out


def test_each_group_is_capped_and_says_how_many_rows_were_left_out(run_diff):
    new = report(*(finding(f"service-{number:02}") for number in range(60)))
    code, out, _ = run_diff(report(), new)
    assert code == 0
    assert out.startswith("60 new, 0 resolved")
    assert sum(line.startswith("info") for line in out.splitlines()) == 50
    assert "Not shown: 10 more. Use --json for all." in out

    _, out, _ = run_diff(report(), new, "--json")
    assert len(json.loads(out)["new_findings"]) == 60


def test_json_output_is_one_object_with_whole_findings(run_diff):
    old = report(finding("gone"), finding("web"))
    new = report(finding("web", severity="high"), finding("fresh"))
    code, out, _ = run_diff(old, new, "--json")
    assert code == 0
    result = json.loads(out)
    assert list(result) == [
        "schema_version",
        "kind",
        "old",
        "new",
        "conclusive",
        "projects_only_in_old",
        "projects_only_in_new",
        "new_findings",
        "resolved_findings",
        "not_verified",
        "changed",
        "unchanged",
    ]
    assert result == diff.compare(old, new)
    assert result["new_findings"] == [
        {**finding("fresh"), "project": "example-project", "first_observed": False}
    ]
    assert result["resolved_findings"] == [
        {**finding("gone"), "project": "example-project"}
    ]
    assert result["unchanged"] == 0


def test_exit_code_is_one_when_either_report_is_incomplete(run_diff):
    same = report(finding("web"))
    partial = report(finding("web"), status="incomplete")
    assert run_diff(same, same)[0] == 0
    for old, new, label in ((partial, same, "old"), (same, partial, "new")):
        code, out, _ = run_diff(old, new)
        assert code == 1
        assert f"Coverage of the {label} report is incomplete" in out
        code, out, _ = run_diff(old, new, "--json")
        assert code == 1
        assert json.loads(out)["conclusive"] is False

    # A partly checked project counts even if the top level claims otherwise.
    hidden = all_projects(report(project="one", status="incomplete"))
    assert run_diff(hidden, hidden)[0] == 1


def test_bad_arguments_exit_two(capsys):
    for arguments in (["diff"], ["diff", "old.json"], ["diff", "a", "b", "c"]):
        with pytest.raises(SystemExit) as exit_info:
            main(arguments)
        assert exit_info.value.code == 2
    capsys.readouterr()


def test_unreadable_files_exit_two_with_one_line(tmp_path, capsys, run_diff):
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps(report()), encoding="utf-8")
    missing = str(tmp_path / "missing.json")
    assert main(["diff", missing, str(saved)]) == 2
    assert capsys.readouterr().err == "oidome diff: Could not read the old report.\n"
    assert main(["diff", str(saved), str(tmp_path)]) == 2
    assert capsys.readouterr().err == "oidome diff: Could not read the new report.\n"

    for raw in (b"not json", b"", b"\xff\xfe\xff", b"[" * 100_000, b'{"a": 1} {}'):
        code, out, err = run_diff(raw, report())
        assert code == 2
        assert out == ""
        assert err == "oidome diff: The old report is not valid JSON.\n"


def test_an_oversized_file_is_refused(monkeypatch, run_diff):
    monkeypatch.setattr(diff, "MAX_BYTES", 20)
    code, _, err = run_diff(report(), report())
    assert code == 2
    assert err == "oidome diff: The old report is too large.\n"


def drop(key):
    return lambda data: data.pop(key)


def put(key, value):
    return lambda data: data.__setitem__(key, value)


def in_finding(change):
    return lambda data: change(data["findings"][0])


INVALID = [
    (drop("schema_version"), "does not have schema_version 2"),
    (put("schema_version", 1), "does not have schema_version 2"),
    (put("schema_version", 3), "does not have schema_version 2"),
    (put("schema_version", "2"), "does not have schema_version 2"),
    (put("schema_version", 2.0), "does not have schema_version 2"),
    (drop("project"), "names neither a project, a repository nor all projects"),
    (put("project", None), "has a missing or invalid project name"),
    (put("project", ["example-project"]), "has a missing or invalid project name"),
    (put("project", ""), "has a missing or invalid project name"),
    (put("project", "p" * 101), "has a missing or invalid project name"),
    (put("project", f"example{ESCAPE}"), "has a missing or invalid project name"),
    (put("project", "example\nproject"), "has a missing or invalid project name"),
    (drop("coverage"), "has a missing or invalid coverage status"),
    (put("coverage", "complete"), "has a missing or invalid coverage status"),
    (put("coverage", {}), "has a missing or invalid coverage status"),
    (put("coverage", {"status": "fine"}), "has a missing or invalid coverage status"),
    (put("coverage", {"status": None}), "has a missing or invalid coverage status"),
    (drop("checks"), "has no list of checks"),
    (put("checks", cloud_run.RULE), "has no list of checks"),
    (drop("findings_omitted"), "has a missing or invalid findings_omitted"),
    (put("findings_omitted", -1), "has a missing or invalid findings_omitted"),
    (put("findings_omitted", "0"), "has a missing or invalid findings_omitted"),
    (put("findings_omitted", False), "has a missing or invalid findings_omitted"),
    (put("findings_omitted", 0.5), "has a missing or invalid findings_omitted"),
    (put("services_requested", "web"), "has an invalid services_requested"),
    (put("services_requested", None), "has an invalid services_requested"),
    (drop("findings"), "has no list of findings"),
    (put("findings", {}), "has no list of findings"),
    (put("findings", ["web"]), "has a finding that is not a JSON object"),
    (put("findings", [None]), "has a finding that is not a JSON object"),
    (in_finding(drop("id")), "has a finding with a missing or invalid id"),
    (in_finding(put("id", 7)), "has a finding with a missing or invalid id"),
    (in_finding(put("id", "")), "has a finding with a missing or invalid id"),
    (in_finding(put("id", "i" * 501)), "has a finding with a missing or invalid id"),
    (
        in_finding(put("id", f"web{ESCAPE}")),
        "has a finding with a missing or invalid id",
    ),
    (
        in_finding(put("id", "web\r\nmore")),
        "has a finding with a missing or invalid id",
    ),
    (in_finding(put("id", "web\tmore")), "has a finding with a missing or invalid id"),
    # A right-to-left override, which would reorder the text on screen.
    (in_finding(put("id", "web‮")), "has a finding with a missing or invalid id"),
    (in_finding(drop("rule")), "has a finding with a missing or invalid rule"),
    (in_finding(put("rule", [])), "has a finding with a missing or invalid rule"),
    (
        in_finding(put("rule", "r" * 101)),
        "has a finding with a missing or invalid rule",
    ),
    (in_finding(put("rule", ESCAPE)), "has a finding with a missing or invalid rule"),
    (in_finding(drop("severity")), "has a finding with a missing or invalid severity"),
    (
        in_finding(put("severity", 3)),
        "has a finding with a missing or invalid severity",
    ),
    (
        in_finding(put("severity", f"high{ESCAPE}")),
        "has a finding with a missing or invalid severity",
    ),
    (
        in_finding(drop("intentional")),
        "has a finding with a missing or invalid intentional",
    ),
    (
        in_finding(put("intentional", "yes")),
        "has a finding with a missing or invalid intentional",
    ),
    (
        in_finding(put("intentional", 1)),
        "has a finding with a missing or invalid intentional",
    ),
    (
        lambda data: data["findings"].append(data["findings"][0]),
        "lists the same finding id more than once",
    ),
]


@pytest.mark.parametrize(("change", "problem"), INVALID)
@pytest.mark.parametrize("position", ["old", "new"])
def test_a_report_with_the_wrong_shape_exits_two(change, problem, position, run_diff):
    good = report(finding("web"))
    bad = copy.deepcopy(good)
    change(bad)
    # The same mistakes are caught in a project inside an all-projects report.
    for broken in (bad, all_projects(bad)):
        if broken is not bad and "schema_version" in problem:
            # Only the version at the top of the file is checked.
            continue
        if broken is not bad and "project" not in bad:
            problem = "has a missing or invalid project name"
        old, new = (broken, good) if position == "old" else (good, broken)
        for flags in ((), ("--json",)):
            code, out, err = run_diff(old, new, *flags)
            assert code == 2
            assert out == ""
            assert err == f"oidome diff: The {position} report {problem}.\n"


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        ([report()], "is not a JSON object"),
        ("report", "is not a JSON object"),
        (None, "is not a JSON object"),
        (
            {**all_projects(), "coverage": {"status": "unknown"}},
            "has a missing or invalid coverage status",
        ),
        ({**all_projects(), "projects": {}}, "has no list of projects"),
        (
            {"schema_version": 2, "scope": "all-projects"},
            "has a missing or invalid coverage status",
        ),
        (all_projects("example-project"), "has a project that is not a JSON object"),
        (
            all_projects(report(), report()),
            "lists the same project more than once",
        ),
        (
            all_projects(
                report(finding("web"), project="one"),
                report(finding("web"), project="two"),
            ),
            "lists the same finding id more than once",
        ),
    ],
)
def test_a_report_that_is_not_a_scan_report_exits_two(content, problem, run_diff):
    code, out, err = run_diff(report(), content)
    assert code == 2
    assert out == ""
    assert err == f"oidome diff: The new report {problem}.\n"


def test_text_from_a_file_never_reaches_the_terminal_as_an_escape(run_diff):
    hostile = finding(
        "web",
        resource=f"projects/example-project/{ESCAPE}",
        next_step=f"Run this now {ESCAPE}",
        evidence={"invocation": ESCAPE, ESCAPE: ESCAPE},
        context={"urls": [ESCAPE]},
        intent_reason=ESCAPE,
        # Keys the diff sets itself, which a finding must not be able to supply.
        reason=ESCAPE,
        first_observed=ESCAPE,
        changes={"severity": {"old": ESCAPE, "new": ESCAPE}},
    )
    hostile["project"] = ESCAPE
    quiet = report(checks=[ESCAPE], services_requested=[ESCAPE])
    pairs = [
        (report(hostile), report()),
        (report(), report(hostile)),
        (report(hostile), quiet),
        (quiet, report(hostile)),
        (report(hostile), report(dict(hostile, severity="high"))),
        (report(hostile), report(hostile)),
    ]
    for old, new in pairs:
        code, out, err = run_diff(old, new)
        assert code in (0, 1)
        assert not any(ord(char) < 32 and char != "\n" for char in out + err)

        code, out, err = run_diff(old, new, "--json")
        assert "\x1b" not in out and "\x07" not in out
        result = json.loads(out)
        assert out == json.dumps(result) + "\n"
        entries = (
            result["new_findings"]
            + result["resolved_findings"]
            + result["not_verified"]
            + result["changed"]
        )
        for entry in entries:
            # The finding is carried as data, and our own keys are ours.
            assert entry["next_step"] == hostile["next_step"]
            assert entry["project"] == "example-project"
            assert entry.get("reason") in (None, *NARROWER)
            assert entry.get("first_observed") in (None, True, False)
            assert "changes" not in entry or entry["changes"] == {
                "severity": {"old": "info", "new": "high"}
            }

    # A resolved finding carries none of the keys it tried to supply.
    resolved = diff.compare(report(hostile), report())["resolved_findings"][0]
    assert not {"reason", "first_observed", "changes"} & set(resolved)


def test_reports_saved_by_scan_can_be_compared(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    members = ["user:ada@example.test"]

    def run(args, **kwargs):
        if args[1:3] == ["projects", "list"]:
            data = [{"projectId": "example-project"}, {"projectId": "example-staging"}]
        elif args[1:3] == ["projects", "get-iam-policy"]:
            data = {"bindings": [{"role": "roles/owner", "members": members}]}
        else:
            data = []
        return subprocess.CompletedProcess(args, 0, json.dumps(data).encode(), b"")

    monkeypatch.setattr(subprocess, "run", run)
    # Comparing "later" with "all" below swaps their order on purpose. Diff refuses
    # a newer report given first, so pin the clock instead of racing a second.
    monkeypatch.setattr(scanner, "_now", lambda: "2025-01-01T12:00:00Z")
    assert main(["scan", "--project", "example-project", "--json-file", "one"]) == 0
    assert main(["scan", "--all-projects", "--json-file", "all"]) == 0
    members.append("user:grace@example.test")
    assert main(["scan", "--all-projects", "--json-file", "later"]) == 0
    capsys.readouterr()

    assert main(["diff", "one", "all"]) == 0
    assert capsys.readouterr().out.startswith("1 new, 0 resolved, 0 not verified")
    assert main(["diff", "all", "later", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert [entry["project"] for entry in result["new_findings"]] == [
        "example-project",
        "example-staging",
    ]
    assert all(not entry["first_observed"] for entry in result["new_findings"])
    assert result["unchanged"] == 2
    assert main(["diff", "later", "all"]) == 0
    out = " ".join(capsys.readouterr().out.split())
    assert out.startswith("0 new, 2 resolved, 0 not verified, 0 changed, 2 unchanged")
    assert "info example-staging broad role grace@example.test as Owner" in out


def test_help_lists_the_command(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["diff", "--help"])
    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    assert "OLD.json" in out and "NEW.json" in out and "--json" in out


def test_repository_reports_can_be_compared(tmp_path, capsys):
    def report(*finding_ids):
        return {
            "schema_version": 2,
            "repo": "web-shop",
            "checks": ["repo.deps.known-vulnerability"],
            "coverage": {"status": "complete"},
            "findings_omitted": 0,
            "findings": [
                {
                    "id": f"repo.deps.known-vulnerability:{finding_id}",
                    "rule": "repo.deps.known-vulnerability",
                    "severity": "high",
                    "intentional": False,
                }
                for finding_id in finding_ids
            ],
        }

    old = "package-lock.json/npm/left-padder@1.0.4/CVE-2099-0001"
    new = "package-lock.json/npm/left-padder@1.0.0/CVE-2099-0001"
    (tmp_path / "old.json").write_text(json.dumps(report(old)))
    (tmp_path / "new.json").write_text(json.dumps(report(new)))
    args = ["diff", str(tmp_path / "old.json"), str(tmp_path / "new.json"), "--json"]
    assert main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["old"]["repo"] == "web-shop"
    # A repository is marked, so it cannot be mistaken for a project of that name.
    assert [item["project"] for item in result["new_findings"]] == ["repo:web-shop"]
    assert [item["id"].split(":", 1)[1] for item in result["resolved_findings"]] == [
        old
    ]


def test_reports_given_in_the_wrong_order_are_refused(tmp_path, capsys):
    def report(scanned_at):
        return {
            "schema_version": 2,
            "scanned_at": scanned_at,
            "repo": "web-shop",
            "checks": [],
            "coverage": {"status": "complete"},
            "findings_omitted": 0,
            "findings": [],
        }

    (tmp_path / "monday.json").write_text(json.dumps(report("2099-01-05T08:00:00Z")))
    (tmp_path / "friday.json").write_text(json.dumps(report("2099-01-09T08:00:00Z")))
    monday, friday = str(tmp_path / "monday.json"), str(tmp_path / "friday.json")
    assert main(["diff", monday, friday]) == 0
    capsys.readouterr()
    assert main(["diff", friday, monday]) == 2
    assert "Give the older one first" in capsys.readouterr().err
