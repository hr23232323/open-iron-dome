import argparse
import json
import os
from urllib.parse import urlsplit

import pytest

from oidome import client


def write(path, value):
    path.write_text(json.dumps(value))
    return str(path)


def request(method, url):
    return {"request": {"method": method, "url": url}}


def spec(paths, **extra):
    return {"openapi": "3.1.0", "paths": paths, **extra}


def invoke(capsys, *options, code=0):
    parser = argparse.ArgumentParser()
    client.add_parser(parser.add_subparsers())
    assert client.run(parser.parse_args(["client", *options, "--json"])) == code
    return json.loads(capsys.readouterr().out)


def test_one_owner_question_from_three_independent_sources(tmp_path, capsys):
    host = "https://api.example.test"
    rows = [
        request("GET", host + "/v1/orders/fixture-owner?key=private-fixture"),
        request("GET", host + "/v1/retired/fixture-owner"),
        request("GET", host + "/v10/retired"),
        request("GET", "https://asset.example.test/v1/orders"),
    ]
    har = write(tmp_path / "sample", {"log": {"entries": rows}})
    current = write(
        tmp_path / "current",
        spec({"/orders/{id}": {"get": {"security": []}}}, security=[{"session": []}]),
    )
    previous = write(
        tmp_path / "previous",
        spec({"/orders/{order}": {"get": {}}}, security=[{"session": []}]),
    )
    actual = write(
        tmp_path / "actual",
        spec({"/orders/{id}": {"get": {}}, "/retired/{id}": {"get": {}}}),
    )
    js = tmp_path / "client.js"
    js.write_text(
        'const x="https://api.example.test/v1";'
        'const y="https://other.example.test/docs";'
        'const SERVER_TOKEN="private-fixture";'
    )
    report = invoke(
        capsys,
        "--api-base",
        host + "/v1",
        "--har",
        har,
        "--bundle",
        str(js),
        "--openapi",
        current,
        "--previous-openapi",
        previous,
        "--server-openapi",
        actual,
    )
    assert report["origins"] == [
        {"origin": host, "sources": ["bundle_1", "har"]},
        {"origin": "https://asset.example.test", "sources": ["har"]},
        {"origin": "https://other.example.test", "sources": ["bundle_1"]},
    ]
    assert report["matched"] == [{"path_item": 1, "method": "GET", "requests": 1}]
    assert report["unmatched"] == [{"har_entry": 2, "method": "GET"}]
    assert report["server_operations_missing_from_published"] == [
        {"server_path_item": 2, "method": "GET"}
    ]
    assert report["declared_auth_changes"] == [
        {
            "previous_path_item": 1,
            "path_item": 1,
            "method": "GET",
            "previous": "required",
            "current": "anonymous_allowed",
        }
    ]
    assert report["bundle_config_candidates"][0]["name"] == "SERVER_TOKEN"
    assert "retired" not in json.dumps(report)
    assert "fixture" not in json.dumps(report)


def test_partial_docs_never_establish_undocumented_operations(tmp_path, capsys):
    host = "https://api.example.test"
    har = write(tmp_path / "har", {"log": {"entries": [request("GET", host + "/x")]}})
    partial = write(tmp_path / "partial", spec({"/x": {"$ref": "remote-doc"}}))
    actual = write(tmp_path / "actual", spec({"/x": {"get": {}}}))
    report = invoke(
        capsys,
        "--har",
        har,
        "--openapi",
        partial,
        "--server-openapi",
        actual,
        "--api-base",
        host,
        code=1,
    )
    assert report["coverage"]["openapi"]["gaps"] == ["unsupported_path"]
    assert (
        report["unmatched"] == report["server_operations_missing_from_published"] == []
    )
    assert report["unverified_requests"] == 1


def test_concrete_paths_take_precedence_over_templates(tmp_path, capsys):
    host = "https://api.example.test"
    har = write(
        tmp_path / "har", {"log": {"entries": [request("GET", host + "/items/mine")]}}
    )
    current = write(
        tmp_path / "doc",
        spec({"/items/{id}": {"get": {}}, "/items/mine": {"post": {}}}),
    )
    report = invoke(capsys, "--har", har, "--api-base", host, "--openapi", current)
    assert report["unmatched"] == [{"har_entry": 1, "method": "GET"}]


def test_ambiguous_path_prevents_presence_and_absence_claims(tmp_path, capsys):
    host = "https://api.example.test"
    har = write(
        tmp_path / "har", {"log": {"entries": [request("GET", host + "/items/mine")]}}
    )
    current = write(
        tmp_path / "doc",
        spec({"/items/{id}": {"get": {}}, "/{resource}/mine": {"get": {}}}),
    )
    report = invoke(
        capsys, "--har", har, "--api-base", host, "--openapi", current, code=1
    )
    assert report["unverified_requests"] == 1
    assert report["unmatched"] == report["matched"] == []


def test_credentials_and_url_parser_cache_stay_out_of_report(tmp_path, capsys):
    # Input, including the fake credentials, is invented.
    earlier = write(tmp_path / "old", {"log": {"entries": []}})
    raw = "https://user:fixture-marker@EXAMPLE.test:443/fixture-marker?q=fixture-marker"
    har = write(
        tmp_path / "new",
        {
            "log": {
                "entries": [
                    {
                        **request("GET", raw),
                        "response": {"content": {"text": "fixture-marker"}},
                    },
                    request("GET", "data:text/plain,fixture-marker"),
                ]
            }
        },
    )
    before = urlsplit.cache_info()
    report = invoke(capsys, "--har", har, "--previous-har", earlier)
    assert urlsplit.cache_info() == before
    assert report["origins_first_seen_in_current_har"] == ["https://example.test"]
    assert "fixture-marker" not in json.dumps(report)
    assert report["coverage"]["har"]["http_requests"] == 1


def test_malformed_artifact_retains_independent_evidence(tmp_path, capsys):
    invalid = tmp_path / "capture"
    invalid.write_text('{"log":{"entries":[],"entries":[]}}')
    js = tmp_path / "web"
    js.write_text('var API_KEY = "fixture";')
    report = invoke(capsys, "--har", str(invalid), "--bundle", str(js), code=1)
    assert report["coverage"]["har"]["gaps"]
    assert report["bundle_config_candidates"][0]["name"] == "API_KEY"


@pytest.mark.parametrize("kind", ["symlink", "fifo", "large"])
def test_bounded_regular_inputs(tmp_path, capsys, monkeypatch, kind):
    path = tmp_path / "selected"
    if kind == "symlink":
        other = tmp_path / "other"
        other.write_text('var API_KEY = "fixture"')
        path.symlink_to(other)
    if kind == "fifo":
        os.mkfifo(path)
    if kind == "large":
        monkeypatch.setattr(client, "FILE_BYTES", 5)
        path.write_text('var API_KEY = "fixture"')
    report = invoke(capsys, "--bundle", str(path), code=1)
    assert report["coverage"]["bundle_1"]["gaps"]
    assert report["bundle_config_candidates"] == []


def test_truncated_har_cannot_establish_session_change(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(client, "MAX_ENTRIES", 1)
    earlier = write(
        tmp_path / "old",
        {
            "log": {
                "entries": [
                    request("GET", "https://first.example.test"),
                    request("GET", "https://second.example.test"),
                ]
            }
        },
    )
    current = write(
        tmp_path / "new",
        {"log": {"entries": [request("GET", "https://second.example.test")]}},
    )
    report = invoke(capsys, "--har", current, "--previous-har", earlier, code=1)
    assert "origins_first_seen_in_current_har" not in report
    assert report["coverage"]["previous_har"]["gaps"] == ["entry_limit"]


def test_bundle_first_seen_counts_literals_independently_of_browser(tmp_path, capsys):
    old = tmp_path / "old.js"
    new = tmp_path / "new.js"
    old.write_text('const a="https://old.example.test/doc";')
    new.write_text('const b="https://new.example.test/doc";')
    report = invoke(capsys, "--bundle", str(new), "--previous-bundle", str(old))
    assert report["origins_first_seen_in_current_bundles"] == [
        "https://new.example.test"
    ]
    assert "origins_first_seen_in_current_har" not in report


def test_excessive_template_comparisons_are_unverified(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(client, "MAX_TEMPLATE_SEGMENTS", 1)
    host = "https://api.example.test"
    har = write(
        tmp_path / "sample",
        {"log": {"entries": [request("GET", host + "/one/example")]}},
    )
    doc = write(tmp_path / "spec", spec({"/one/{id}": {"get": {}}}))
    report = invoke(capsys, "--har", har, "--openapi", doc, "--api-base", host, code=1)
    assert report["coverage"]["har"]["gaps"] == ["template_comparison_limit"]
    assert report["unverified_requests"] == 1
    assert report["unmatched"] == []


def test_missing_scoped_evidence_never_means_quiet(tmp_path, capsys):
    log = write(
        tmp_path / "log",
        [
            {"logName": "projects/other/logs/run.googleapis.com%2Frequests"},
            {"bad": "record"},
            {
                "logName": "projects/demo-shop/logs/run.googleapis.com%2Frequests",
                "resource": {
                    "type": "cloud_run_revision",
                    "labels": {
                        "location": "us-central1",
                        "service_name": "web",
                        "project_id": "demo-shop",
                    },
                },
                "httpRequest": {
                    "requestUrl": "https://api.example.test/private",
                    "status": True,
                },
            },
        ],
    )
    doc = write(tmp_path / "spec", spec({}))
    report = invoke(
        capsys,
        "--request-log",
        log,
        "--project",
        "demo-shop",
        "--service",
        "us-central1/web",
        "--api-base",
        "https://api.example.test",
        "--openapi",
        doc,
        code=1,
    )
    coverage = report["coverage"]["request_log"]
    assert coverage["outside_scope_rows"] == coverage["unclassified_rows"] == 1
    assert coverage["scoped_request_rows"] == coverage["unusable_scoped_rows"] == 1
    assert coverage["api_base_rows"] == 0
    assert "empty_api_sample" in coverage["gaps"]
    assert report["log_matched"] == report["log_unmatched"] == []


def test_log_export_checks_only_bound_rows(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(client, "MAX_ENTRIES", 1)
    log = write(tmp_path / "log", [{"logName": "projects/other/logs/foo"}] * 2)
    doc = write(tmp_path / "spec", spec({}))
    report = invoke(
        capsys,
        "--request-log",
        log,
        "--project",
        "demo-shop",
        "--service",
        "us-central1/web",
        "--api-base",
        "https://api.example.test",
        "--openapi",
        doc,
        code=1,
    )
    coverage = report["coverage"]["request_log"]
    assert coverage["entries_checked"] == 1
    assert "entry_limit" in coverage["gaps"]


@pytest.mark.parametrize(
    "options",
    [
        ["--request-log", "file", "--project", "demo-shop"],
        ["--request-log", "file", "--project", "demo-shop", "--service", "web"],
        ["--request-log", "file", "--service", "region/web"],
        ["--request-log", "file", "--service", "region/web", "--project", "not/valid"],
        ["--request-log", "file", "--service", "region/web", "--project", "demo-shop"],
        ["--project", "demo-shop", "--openapi", "file"],
    ],
)
def test_log_comparison_requires_unambiguous_scope(options):
    parser = argparse.ArgumentParser()
    client.add_parser(parser.add_subparsers())
    assert client.run(parser.parse_args(["client", *options])) == 2
