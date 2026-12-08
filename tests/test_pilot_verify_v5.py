"""Offline checks for protocol v5's structure (no database, no network)."""

import pytest

pytest.importorskip("psycopg")
pytest.importorskip("httpx")

from democratize_security.pilot import verify as v4  # noqa: E402
from democratize_security.pilot import verify_v5  # noqa: E402


def test_v5_keeps_every_v4_check_and_adds_its_own():
    assert verify_v5.ORDER[: len(v4.ORDER)] == v4.ORDER
    assert set(verify_v5.ORDER) - set(v4.ORDER) == set(verify_v5.READ_ONLY + verify_v5.WRITES)
    assert len(verify_v5.ORDER) == len(set(verify_v5.ORDER)) == 17
    assert verify_v5.PROTOCOL == "synthetic-reference-v5" != v4.PROTOCOL


def test_hint_dictionary_covers_the_v4_hints():
    assert {"X-Tenant-ID", "X-Organization-ID"} <= set(verify_v5.HINT_HEADERS)
    assert {"tenant_id", "organization"} <= set(verify_v5.HINT_PARAMETERS)


def test_incomplete_coverage_never_passes():
    checks = [v4.Check(name, "pass") for name in verify_v5.ORDER[:-1]]
    report = verify_v5.summarize(checks)
    assert (report["coverage"], report["outcome"]) == ("incomplete", "incomplete")
    report = verify_v5.summarize([*checks, v4.Check(verify_v5.ORDER[-1], "pass")])
    assert (report["protocol"], report["coverage"], report["outcome"]) == (
        verify_v5.PROTOCOL,
        "complete",
        "pass",
    )


def test_each_hint_is_probed_alone_and_in_bundles():
    sets = verify_v5.hint_sets("org-x")
    singles = [s for s in sets if len(s[0]) + len(s[1]) == 1]
    every = (
        len(verify_v5.HINT_HEADERS)
        + len(verify_v5.HINT_PARAMETERS)
        + len(verify_v5.SCOPE_PARAMETERS)
    )
    assert len(singles) == every
    assert len(sets) == every + 3
    assert all("org-x" in {*h.values(), *p.values()} or p for h, p in singles)


def test_route_inventory_counts_only_operations():
    document = {
        "paths": {
            "/invoices/{invoice_id}": {"parameters": [], "summary": "x", "get": {}, "patch": {}},
            "/health": {"get": {}},
        }
    }
    assert verify_v5.served_operations(document) == {
        ("/invoices/{}", "get"),
        ("/invoices/{}", "patch"),
        ("/health", "get"),
    }
    assert verify_v5.served_operations({"paths": {"/health": {"get": {}, "x-note": 1}}}) == {
        ("/health", "get")
    }
    for malformed in (
        {"paths": {"/health": None}},
        {"openapi": "3.1.0"},
        None,
        # A referenced Path Item would hide its operations from the count.
        {"paths": {"/hidden": {"$ref": "#/components/pathItems/hidden"}}},
        {"paths": {"/health": {"gett": {}}}},
        {"paths": {"/health": {"get": None}}},
    ):
        with pytest.raises(AssertionError):
            verify_v5.served_operations(malformed)


def test_a_record_has_the_contract_fields_and_types():
    record = {"id": 1, "description": "x", "amount_cents": 3}
    assert verify_v5.is_record(record)
    for wrong in (
        {**record, "amount_cents": 3.0},
        {**record, "amount_cents": True},
        {**record, "description": None},
        {**record, "id": "1"},
        {**record, "tenant_id": "org"},
        {"id": 1, "description": "x"},
        [record],
    ):
        assert not verify_v5.is_record(wrong), wrong


@pytest.mark.parametrize(
    ("v4_outcome", "privileges", "merged"),
    [
        ("pass", "pass", "pass"),
        ("pass", "fail", "fail"),
        ("pass", "not_evaluated", "not_evaluated"),
        # A known missing grant is not erased by an unrelated error.
        ("not_evaluated", "fail", "fail"),
        ("fail", "not_evaluated", "fail"),
        ("fail", "fail", "fail"),
        ("not_evaluated", "pass", "not_evaluated"),
    ],
)
def test_fixture_results_merge_with_failure_first(v4_outcome, privileges, merged):
    result = verify_v5.merge_fixture(
        v4.Check("fixture_configuration", v4_outcome, "v4"),
        v4.Check("privileges", privileges, "grant"),
    )
    assert (result.id, result.outcome) == ("fixture_configuration", merged)
