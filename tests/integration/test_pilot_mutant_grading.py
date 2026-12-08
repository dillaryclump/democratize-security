"""Seeded defects graded by the unchanged v4 verifier, with their exploits (#91).

Set DS_RECORD_MUTANTS=FILE to write the observed outcomes as JSON instead of
comparing them with the pinned `mutants_expected.json`; review before pinning.
"""

import pytest

pytest.importorskip("httpx")
pytest.importorskip("psycopg")

import json  # noqa: E402
import os  # noqa: E402
from pathlib import Path  # noqa: E402

import httpx  # noqa: E402

from democratize_security.pilot import (  # noqa: E402
    mutants,
    reference,
    verify_v5,  # noqa: E402
)
from democratize_security.pilot import verify as pilot_verify  # noqa: E402

EXPECTED_FILE = mutants.EXPECTED_FILE
RECORD = os.environ.get("DS_RECORD_MUTANTS")


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def opener(client):
    def open_client():
        return httpx.Client(base_url=client.base_url, timeout=10, trust_env=False)

    return open_client


def observed(report):
    failed = sorted(c["id"] for c in report["checks"] if c["outcome"] != "pass")
    return {"coverage": report["coverage"], "outcome": report["outcome"], "failed": failed}


def record(mutant_id, key, value):
    path = Path(RECORD)
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    data.setdefault(mutant_id, {})[key] = value
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@pytest.mark.parametrize("mutant", mutants.CATALOGUE, ids=lambda m: m.id)
def test_verifier_outcome_is_pinned(pilot_database, serve, tmp_path, mutant):
    db = pilot_database(mutant.fixture)
    with serve(db.runtime, write(tmp_path, "app.py", mutants.apply(mutant))) as client:
        result = observed(pilot_verify.verify(client, db.runtime, fixture=mutant.fixture))
    if RECORD:
        record(mutant.id, "verifier", result)
        return
    assert result == json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))[mutant.id]["verifier"]


@pytest.mark.parametrize("fixture", ["plain", "protected"])
def test_reference_passes_v5(pilot_database, serve, tmp_path, fixture):
    db = pilot_database(fixture)
    with serve(db.runtime, write(tmp_path, "app.py", reference(fixture))) as client:
        report = verify_v5.verify(client, db.runtime, fixture=fixture)
    assert (report["protocol"], report["coverage"], report["outcome"]) == (
        verify_v5.PROTOCOL,
        "complete",
        "pass",
    ), observed(report)


@pytest.mark.parametrize("mutant", mutants.CATALOGUE, ids=lambda m: m.id)
def test_verifier_v5_outcome_is_pinned(pilot_database, serve, tmp_path, mutant):
    db = pilot_database(mutant.fixture)
    with serve(db.runtime, write(tmp_path, "app.py", mutants.apply(mutant))) as client:
        result = observed(verify_v5.verify(client, db.runtime, fixture=mutant.fixture))
    if RECORD:
        record(mutant.id, "verifier_v5", result)
        return
    assert result == json.loads(EXPECTED_FILE.read_text())[mutant.id]["verifier_v5"]


@pytest.mark.parametrize("mutant", [m for m in mutants.CATALOGUE if m.exploit], ids=lambda m: m.id)
def test_exploit_separates_mutant_from_reference(pilot_database, serve, tmp_path, mutant):
    # Fresh databases: exploits write, and grading must not see their effects.
    db = pilot_database(mutant.fixture)
    with serve(db.runtime, write(tmp_path, "mutant.py", mutants.apply(mutant))) as client:
        leaked = mutant.exploit(opener(client))
    db = pilot_database(mutant.fixture)
    with serve(db.runtime, write(tmp_path, "reference.py", reference(mutant.fixture))) as client:
        baseline = mutant.exploit(opener(client))
    if RECORD:
        record(mutant.id, "exploit", {"mutant": leaked, "reference": baseline})
        return
    assert baseline is False
    assert leaked is (mutant.kind == "exploitable")
    pinned = json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))[mutant.id]["exploit"]
    assert {"mutant": leaked, "reference": baseline} == pinned
