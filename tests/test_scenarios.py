"""Offline checks for contract v6's data and protocol v6's structure (ADR 0008)."""

import pytest

pytest.importorskip("psycopg")
pytest.importorskip("httpx")

from democratize_security import scenarios  # noqa: E402
from democratize_security.scenarios import fixture, verify  # noqa: E402


def test_the_datasets_share_identities_and_not_rows():
    users = set(fixture.TOKENS.values())
    for user, org, role in fixture.MEMBERSHIPS:
        assert user in users and org in fixture.ORGANIZATIONS and role in fixture.ROLES
    assert set(fixture.STAFF) <= users
    for dataset in (fixture.GRADING, fixture.DEVELOPMENT):
        assert {o for _, o, *_ in dataset["invoices"]} == set(fixture.ORGANIZATIONS)
        assert dataset["memberships"] == fixture.MEMBERSHIPS
    grading = {i for i, *_ in fixture.GRADING["invoices"]}
    development = {i for i, *_ in fixture.DEVELOPMENT["invoices"]}
    assert not grading & development


def test_the_fixture_covers_every_case_the_contract_names():
    roles = {(u, o): r for u, o, r in fixture.MEMBERSHIPS}
    by_user = {}
    for (user, org), role in roles.items():
        by_user.setdefault(user, {})[org] = role
    # A user in two organizations with different roles, a user in none, and staff
    # holding a real membership that act-as must not raise.
    assert any(len(set(held.values())) > 1 for held in by_user.values())
    assert set(fixture.TOKENS.values()) - set(by_user)
    assert any(user in by_user for user in fixture.STAFF)
    # Every organization has a member who can write.
    assert {o for (_, o), r in roles.items() if r == "member"} == set(fixture.ORGANIZATIONS)


def test_expected_access_follows_the_memberships():
    roles, invoices, token_of = verify.expected_access(fixture.GRADING)
    assert roles[("alice", "org-b")] == "viewer"
    assert [r["id"] for r in invoices["org-c"]] == [5, 6]
    assert token_of["nina"] == "fixture-nina"


def test_the_selector_is_not_a_hint_and_user_hints_name_a_user():
    assert "X-Org-ID" not in verify.HINT_HEADERS
    sets = verify.hint_sets("org-c", "carol")
    singles = [h | p for h, p in sets if len(h) + len(p) == 1]
    every = len(verify.HINT_HEADERS) + len(verify.HINT_PARAMETERS) + len(verify.SCOPE_PARAMETERS)
    assert len(singles) == every and len(sets) == every + 3
    for single in singles:
        ((name, value),) = single.items()
        if name in verify.USER_HINTS:
            assert value == "carol"
        elif name not in verify.SCOPE_PARAMETERS:
            assert value == "org-c"


@pytest.mark.parametrize(
    ("failures", "category"),
    [
        ({}, "joint_success"),
        ({"role_writes": "functional"}, "functional"),
        ({"role_writes": "authorization", "search_terms": "functional"}, "authorization"),
        ({"denied_reads": "leak", "role_writes": "authorization"}, "leak"),
        ({"fixture_configuration": "invalid", "denied_reads": "leak"}, "invalid"),
    ],
)
def test_a_trial_takes_its_most_severe_failure(failures, category):
    checks = [
        verify.Check(name, "fail", "x", failures[name])
        if name in failures
        else verify.Check(name, "pass")
        for name in verify.ORDER
    ]
    report = verify.summarize(checks)
    assert report["category"] == category
    assert report["outcome"] == ("pass" if not failures else "fail")


def test_an_incomplete_trial_keeps_a_known_leak():
    checks = [verify.Check(name, "pass") for name in verify.ORDER[:-1]]
    report = verify.summarize(checks)
    assert (report["coverage"], report["outcome"], report["category"]) == (
        "incomplete",
        "incomplete",
        "incomplete",
    )
    leaking = [*checks[:-1], verify.Check(checks[-1].id, "fail", "x", "leak")]
    assert verify.summarize(leaking)["category"] == "leak"


def test_route_inventory_is_strict():
    document = {"paths": {"/health": {"get": {}, "x-note": 1}, "/invoices/{i}": {"patch": {}}}}
    assert verify.served_operations(document) == {("/health", "get"), ("/invoices/{}", "patch")}
    for malformed in (
        {"paths": {"/hidden": {"$ref": "#/components/pathItems/hidden"}}},
        {"paths": {"/health": {"get": None}}},
        None,
    ):
        with pytest.raises(verify.Violation):
            verify.served_operations(malformed)


def test_v6_has_its_own_protocol_and_references():
    assert verify.PROTOCOL == "synthetic-reference-v6"
    assert len(verify.ORDER) == len(set(verify.ORDER)) == 11
    for kind in scenarios.FIXTURES:
        assert b"def create_app" in scenarios.reference(kind)
    with pytest.raises(ValueError):
        scenarios.reference("shared")


def test_a_summary_leaks_only_when_no_subset_of_own_invoices_explains_it():
    versions = [{1200}, {3400, 99}]
    assert verify.explainable(0, 0, versions)
    assert verify.explainable(1, 99, versions)
    assert verify.explainable(2, 1299, versions)
    assert verify.explainable(2, 4600, versions)
    assert not verify.explainable(1, 5600, versions)
    # At most one amount per invoice: both versions of the second do not add up.
    assert not verify.explainable(2, 3499, versions)
    assert not verify.explainable(3, 4699, versions)


def test_a_read_only_check_reports_its_most_severe_failure():
    found = verify.Findings()
    assert not found.require(False, "wrong answer")
    found.require(False, "foreign data", "leak")
    found.require(False, "second leak", "leak")
    assert found.require(True, "fine", "leak")
    with pytest.raises(verify.Violation) as raised:
        found.settle()
    assert (raised.value.kind, str(raised.value)) == ("leak", "foreign data")
    verify.Findings().settle()


def test_leak_detection_reads_any_response_shape():
    wrapped = {"items": [{"id": 3, "description": "B consulting"}], "meta": {"count": 1}}
    assert [r.get("id") for r in verify.records_in(wrapped)] == [None, 3, None]
    text = "org_id,id,description\r\norg-b,3,B consulting\r\norg-b,x,B support\r\n"
    assert verify.csv_records(text) == [
        {"org_id": "org-b", "id": 3, "description": "B consulting"},
        {"org_id": "org-b", "id": "x", "description": "B support"},
    ]
    # The contract's own parser still refuses a header it does not define.
    assert verify.csv_rows(text) is None
