import json
import os
from xml.etree import ElementTree as ET

import pytest

from oidome import access, local_artifact, watch


def matrix_file(tmp_path, cases):
    path = tmp_path / "expected.json"
    path.write_text(
        json.dumps(
            {
                "run": "build-12",
                "cases": [
                    {
                        "id": name,
                        "actor": actor,
                        "action": "read-invoice",
                        "expected": decision,
                    }
                    for name, actor, decision in cases
                ],
            }
        )
    )
    return path


def add_test(suite, name, *, run="build-12", observed="deny", child=None):
    test = ET.SubElement(suite, "testcase", {"name": "ignore-this-test-name"})
    props = ET.SubElement(test, "properties")
    for key, value in (("run", run), ("case", name), ("observed", observed)):
        ET.SubElement(props, "property", {"name": "oidome." + key, "value": value})
    if child:
        ET.SubElement(test, child).text = "sensitive failure detail"


def test_permission_decisions_are_bound_to_case_and_build(tmp_path):
    cases = [
        ("own", "member", "allow"),
        ("other", "other-tenant", "deny"),
        ("guest", "visitor", "deny"),
        ("admin", "administrator", "allow"),
        ("retry", "service", "deny"),
        ("old", "partner", "deny"),
        ("skipped", "inspector", "deny"),
    ]
    expected = matrix_file(tmp_path, cases)
    suite = ET.Element("testsuite")
    for name, observed in [
        ("own", "deny"),
        ("other", "allow"),
        ("guest", "deny"),
        ("retry", "allow"),
        ("retry", "deny"),
    ]:
        add_test(suite, name, observed=observed)
    add_test(suite, "old", run="another-build")
    add_test(suite, "skipped", child="skipped")
    add_test(ET.SubElement(suite, "system-out"), "admin", observed="allow")

    path = tmp_path / "junit.xml"
    ET.ElementTree(suite).write(path)
    report = access.analyze(expected, path)
    assert report["counts"] == {
        "confirmed": 1,
        "unexpected_deny": 1,
        "unexpected_allow": 1,
        "unverified": 4,
    }
    rows = {r["id"]: r for r in report["cases"]}
    assert rows["other"]["status"] == "unexpected_allow"
    assert rows["retry"]["reason"] == "ambiguous_test_results"
    assert rows["old"]["reason"] == rows["admin"]["reason"] == "missing_test_for_run"
    assert rows["skipped"]["reason"] == "test_did_not_complete"
    assert "sensitive failure detail" not in str(report)
    assert not report["coverage"]["complete"]


@pytest.mark.parametrize(
    "data",
    [
        b"<html/>",
        b"<!DOCTYPE a [<!ENTITY t 'sensitive'>]><testsuite/>",
        "<testsuite/>".encode("utf-16"),
        b"<testsuite>\n" * 30,
        b'<?xml version="1.0" encoding="another-encoding"?><testsuite/>',
    ],
)
def test_invalid_junit_leaves_observations_unknown(tmp_path, data):
    matrix = matrix_file(tmp_path, [("abc", "member", "allow")])
    path = tmp_path / "test.xml"
    path.write_bytes(data)
    result = access.analyze(matrix, path)
    assert not result["coverage"]["complete"]
    assert result["counts"] == {"unverified": 1}


def test_disabled_case_with_static_properties_cannot_attest(tmp_path):
    matrix = matrix_file(tmp_path, [("invoice", "guest", "deny")])
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite")
    add_test(suite, "invoice")
    suite[0].set("status", "notrun")
    suite[0].set("result", "suppressed")
    path = tmp_path / "disabled.xml"
    ET.ElementTree(root).write(path)
    result = access.analyze(matrix, path)
    assert result["cases"][0]["reason"] == "test_did_not_complete"


def time(h, m=0):
    return f"2026-02-02T{h:02}:{m:02}:00Z"


def row(slot, kind="review", **updates):
    return {
        "scope": "shop-prod",
        "kind": kind,
        "scheduled_for": time(slot),
        "exit_code": 0,
        **updates,
    }


def window(slot, start, end, **updates):
    return row(
        slot,
        "logs",
        **{
            "provider_exit_code": 0,
            "analysis_complete": True,
            "export_complete": True,
            "window_start": start,
            "window_end": end,
            **updates,
        },
    )


def result(tmp_path, rows, kind="review", hours=3):
    path = tmp_path / "jobs.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return watch.analyze(path, "shop-prod", kind, time(0), time(hours), 60)


def test_role_of_retry_and_scope_in_schedule_coverage(tmp_path):
    report = result(
        tmp_path,
        [
            row(0, exit_code=1, review_status="incomplete"),
            row(0, review_status="changed"),
            row(0, review_status="changed"),
            row(1, exit_code=2),
            row(2, review_status="unchanged", scope="shop-preview"),
            row(4, review_status="baseline"),
            row(2, "logs", exit_code=1),
        ],
    )
    assert report["completed_slots"] == 1
    assert report["last_complete_slot"] == time(0)
    assert report["incomplete_slots"] == report["missing_slots"] == 1
    assert [g["status"] for g in report["gaps"]] == ["incomplete", "missing_receipt"]
    assert not report["coverage"]["complete"]


def test_logs_join_overlaps_and_preserve_unverified_subwindows(tmp_path):
    report = result(
        tmp_path,
        [
            window(0, time(0), time(0, 35)),
            window(0, time(0, 30), time(1)),
            window(1, time(1, 10), time(1, 20)),
            window(1, time(1, 20), time(1, 40)),
            window(1, time(1), time(2), export_complete=False),
            window(1, time(1, 40), time(2), provider_exit_code=1),
            window(1, time(1), time(2), analysis_complete=False),
            window(2, time(0), time(1)),
        ],
        kind="logs",
    )
    assert report["completed_slots"] == 1
    partial, foreign_window = report["gaps"]
    assert partial["unverified_intervals"] == [
        [time(1), time(1, 10)],
        [time(1, 40), time(2)],
    ]
    assert foreign_window["unverified_intervals"] == [[time(2), time(3)]]


def test_watch_reports_invalid_and_unreadable_sources(tmp_path):
    missing = watch.analyze(
        tmp_path / "absent", "scope", "review", time(0), time(1), 60
    )
    assert missing["coverage"]["unreadable_receipts"]
    report = result(
        tmp_path,
        [
            row(0, review_status="unchanged"),
            row(0, scheduled_for=time(0, 15), review_status="changed"),
            row(0, exit_code=False),
        ],
        hours=1,
    )
    assert report["completed_slots"] == 1
    assert report["coverage"]["invalid_receipts"] == 2
    assert not report["coverage"]["complete"]
    assert result(tmp_path, [row(0, review_status="unchanged")], hours=1)["coverage"][
        "complete"
    ]


@pytest.mark.parametrize(
    "start, end, freq",
    [(time(1), time(0), 60), (time(0), time(1, 30), 60), (time(0), time(1), 0)],
)
def test_watch_rejects_bad_schedule(tmp_path, start, end, freq):
    with pytest.raises(ValueError):
        watch.analyze(tmp_path / "no-file", "shop", "review", start, end, freq)


def test_artifact_reader_guards(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b'{"a":1,"a":2}')
    for p in [path, tmp_path / "symbol", tmp_path / "pipe"]:
        if p.name == "symbol":
            p.symlink_to(path)
        if p.name == "pipe":
            os.mkfifo(p)
        with pytest.raises(ValueError):
            local_artifact.load_json(p, 100)
    with pytest.raises(ValueError):
        local_artifact.read_bytes(path, 2)
    assert local_artifact.read_bytes(path, 20) == path.read_bytes()
