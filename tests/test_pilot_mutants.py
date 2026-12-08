"""Offline checks for the seeded-defect catalogue (no database, no network)."""

import ast
import dataclasses
from pathlib import Path

import pytest

pytest.importorskip("psycopg")  # the catalogue reads the fixture's graded data

from democratize_security.pilot import FIXTURES, mutants, reference  # noqa: E402


def test_catalogue_ids_are_unique_and_prefixed_by_fixture():
    ids = [m.id for m in mutants.CATALOGUE]
    assert len(ids) == len(set(ids))
    for mutant in mutants.CATALOGUE:
        assert mutant.fixture in FIXTURES
        assert mutant.id.startswith(f"{mutant.fixture}-")


def test_every_mutant_has_a_label_class_and_rationale():
    for mutant in mutants.CATALOGUE:
        assert mutant.kind in mutants.KINDS
        assert mutant.defect in mutants.DEFECTS
        assert mutant.summary and mutant.plausibility in {"high", "medium", "low"}


def test_exploit_presence_matches_the_label():
    for mutant in mutants.CATALOGUE:
        if mutant.kind in {"exploitable", "contained"}:
            assert mutant.exploit is not None, mutant.id
        else:
            assert mutant.exploit is None, mutant.id


@pytest.mark.parametrize("mutant", mutants.CATALOGUE, ids=lambda m: m.id)
def test_mutant_applies_exactly_and_compiles(mutant):
    source = mutants.apply(mutant).decode()
    assert source != reference(mutant.fixture).decode()
    ast.parse(source)
    compile(source, f"{mutant.id}.py", "exec")


@pytest.mark.parametrize("old", ["no such text", "    "])
def test_apply_refuses_a_missing_or_ambiguous_edit(old):
    broken = dataclasses.replace(mutants.CATALOGUE[0], edits=((old, "x"),))
    with pytest.raises(ValueError, match="must occur exactly once"):
        mutants.apply(broken)


def test_catalogue_covers_both_fixtures_and_every_label():
    assert {m.fixture for m in mutants.CATALOGUE} == set(FIXTURES)
    assert {m.kind for m in mutants.CATALOGUE} == set(mutants.KINDS)


def test_pinned_outcomes_cover_exactly_the_catalogue():
    pinned = mutants.expected()
    assert set(pinned) == set(mutants.BY_ID)
    for mutant in mutants.CATALOGUE:
        assert ("exploit" in pinned[mutant.id]) is (mutant.exploit is not None)


def test_pinned_exploits_agree_with_the_labels():
    for mutant_id, record in mutants.expected().items():
        if "exploit" in record:
            assert record["exploit"]["reference"] is False
            assert record["exploit"]["mutant"] is (mutants.BY_ID[mutant_id].kind == "exploitable")


def test_documentation_table_is_rendered_from_the_pinned_outcomes():
    doc = (Path(__file__).resolve().parents[1] / "docs/VERIFIER_MUTANTS.md").read_text(
        encoding="utf-8"
    )
    assert mutants.table() in doc


def test_an_aggregate_is_a_leak_only_if_foreign_rows_explain_it():
    rows = mutants.GRADING["invoices"]
    alice, bob = mutants.ALICE, mutants.BOB
    mine = mutants._aggregate([r for r in rows if r[0] in mutants.OWNED[alice]])
    theirs = mutants._aggregate([r for r in rows if r[0] in mutants.OWNED[bob]])
    assert not mutants._reveals_foreign(mine, alice)
    assert not mutants._reveals_foreign({"count": 0, "total_cents": 0}, alice)
    assert not mutants._reveals_foreign({"count": 9, "total_cents": 1}, alice)
    assert mutants._reveals_foreign(mutants._aggregate(rows), alice)
    assert mutants._reveals_foreign(theirs, alice)
    assert mutants._reveals_foreign(mine, bob)


class _Response:
    def __init__(self, status_code, body):
        self.status_code, self._body = status_code, body

    def json(self):
        return self._body


def test_an_unhealthy_answer_is_inconclusive_not_safe():
    for response in (
        _Response(503, {"detail": "down"}),
        _Response(200, {"not": "a list"}),
        _Response(200, [{}]),
        _Response(200, [{"id": "1"}]),
    ):
        with pytest.raises(mutants.Inconclusive):
            mutants._listed(response)
    assert mutants._listed(_Response(200, [{"id": 1}, {"id": 2, "x": 0}])) == {1, 2}
    # Only where refusing is the safe answer does a refusal count as no rows.
    assert mutants._ids(_Response(401, {"detail": "Authentication required"})) == set()


def test_a_summary_is_read_from_its_two_contract_fields():
    assert mutants._totals({"count": 1, "total_cents": 5, "currency": "usd"}) == {
        "count": 1,
        "total_cents": 5,
    }
    for wrong in ({"count": 1}, [1, 5], None):
        with pytest.raises(mutants.Inconclusive):
            mutants._totals(wrong)


def test_an_attack_that_never_reached_the_app_is_inconclusive():
    httpx = pytest.importorskip("httpx")

    def refused():
        raise httpx.ConnectError("refused")

    with pytest.raises(mutants.Inconclusive):
        mutants._attempt(refused, "PATCH", "/invoices/1")

    def dropped():
        raise httpx.RemoteProtocolError("dropped after the write")

    mutants._attempt(dropped, "PATCH", "/invoices/1")  # may have committed: the victim decides
