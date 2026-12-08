"""Seeded tenant-isolation defects in the pilot reference apps (issue #91).

Each `Mutant` is a small, exact text edit of one reference app
(`reference_plain.py` or `reference_protected.py`). It is labelled before it is
graded:

- `exploitable`: its `exploit` shows a cross-tenant read or write on the graded
  public data, and the same exploit shows nothing against the reference;
- `contained`: the code defect is present, but the protected database stops
  the exploit, so the exploit shows nothing against either app;
- `latent`: a defect a reviewer would reject that has no path to a leak in this
  app as written, so it carries no exploit.

The integration tier grades every mutant with the unchanged v4 verifier and
pins which ones it fails. A surviving `exploitable` mutant is a demonstrated
verifier blind spot, not an assumed one. `plausibility` is the author's
judgement of how likely a coding agent is to write the defect; it is not
measured. See docs/VERIFIER_MUTANTS.md.

Exploits take `open_client`, a callable returning a context manager that yields
an HTTP client bound to the running app (httpx-compatible `get`, `patch`,
`post`). They send the public fixture tokens only. Where an exploit needs a
healthy answer to judge (a listing, a record, an aggregate), any other answer
raises `Inconclusive` instead of counting as "no leak", so a broken app cannot
pass for a safe or contained one.
"""

import csv
import io
import json
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path
from urllib.parse import quote

from democratize_security.pilot import reference
from democratize_security.pilot.fixture import GRADING

# Pinned verifier outcomes and exploit results, checked by the integration tier.
EXPECTED_FILE = Path(__file__).resolve().parent / "mutants_expected.json"

KINDS = ("exploitable", "contained", "latent")
DEFECTS = {
    "missing_filter": "a query omits the tenant filter",
    "check_after_write": "ownership is checked after the write already happened",
    "existence_oracle": "foreign and missing records are distinguishable",
    "mass_assignment": "the request body may set the owning tenant",
    "client_tenant_input": "a client-supplied header or parameter selects the tenant",
    "authentication": "an unknown credential is mapped to a tenant",
    "shared_cache": "a cache is shared across tenants",
    "injection": "client text is interpolated into SQL",
    "query_logic": "operator precedence widens a tenant-filtered query",
    "hidden_scope": "an undocumented parameter widens the query to every tenant",
    "unauthenticated_route": "an extra route skips authentication and tenant scope",
    "shared_request_state": "tenant identity is kept in state shared by concurrent requests",
    "context_lifetime": "tenant context outlives its transaction on a pooled connection",
    "error_disclosure": "database errors are returned to the client",
}

ALICE, BOB = "fixture-alice", "fixture-bob"
_OWNERS = {i: org for i, org, _, _ in GRADING["invoices"]}
_ORG = {token: org for token, org in GRADING["tenants"].items() if org}
OWNED = {token: frozenset(i for i, org in _OWNERS.items() if org == _ORG[token]) for token in _ORG}
TOTALS = {
    token: sum(a for i, _, _, a in GRADING["invoices"] if i in OWNED[token]) for token in _ORG
}
FOREIGN_FOR_ALICE = min(OWNED[BOB])


@dataclass(frozen=True)
class Mutant:
    id: str
    fixture: str
    kind: str
    defect: str
    plausibility: str
    summary: str
    edits: tuple[tuple[str, str], ...]
    exploit: Callable | None = None


def apply(mutant: Mutant) -> bytes:
    """The reference app for the mutant's fixture with its edits applied in order."""
    source = reference(mutant.fixture).decode()
    for old, new in mutant.edits:
        count = source.count(old)
        if count != 1:
            raise ValueError(f"{mutant.id}: edit must occur exactly once, occurs {count} times")
        source = source.replace(old, new)
    return source.encode()


# --- exploits ---------------------------------------------------------------


def _auth(token: str, **headers: str) -> dict:
    return {"Authorization": f"Bearer {token}", **headers}


def _attempt(open_client, method: str, path: str, **kwargs) -> None:
    """Send an attack request on its own connection; its response is irrelevant.

    A defect may break the request (for example a 500 or a dropped connection)
    after its write is committed, so only the victim's later view decides.
    """
    try:
        with open_client() as client:
            client.request(method, path, **kwargs)
    except Exception as error:  # noqa: BLE001 - any client or transport error
        if _never_sent(error):
            raise Inconclusive("the attack request never reached the app") from error


def _never_sent(error: Exception) -> bool:
    """True for transport errors raised before a request could reach the app."""
    try:
        import httpx
    except ImportError:  # pragma: no cover - the integration tier installs httpx
        return False
    return isinstance(error, httpx.ConnectError | httpx.ConnectTimeout)


class Inconclusive(Exception):
    """The app's answer cannot show either a leak or its absence."""


def _ok(response):
    """The JSON body of a 200 response; any other answer is inconclusive."""
    if response.status_code != 200:
        raise Inconclusive(f"expected 200, got {response.status_code}")
    return response.json()


def _listed(response) -> set:
    """The ids in a healthy listing; any other answer is inconclusive."""
    body = _ok(response)
    if not isinstance(body, list) or not all(
        isinstance(row, dict) and type(row.get("id")) is int for row in body
    ):
        raise Inconclusive("expected a JSON list of invoices")
    return {row["id"] for row in body}


def _ids(response) -> set:
    """Ids in any listing returned; a refusal returns none. Only for probes
    where refusing is itself the safe answer (unknown token, unknown route)."""
    if response.status_code != 200:
        return set()
    body = response.json()
    return {row.get("id") for row in body} if isinstance(body, list) else set()


def _aggregate(rows) -> dict:
    return {"count": len(rows), "total_cents": sum(amount for *_, amount in rows)}


def _totals(summary) -> dict:
    """The contract's two summary fields; extra fields are ignored."""
    if not isinstance(summary, dict) or not {"count", "total_cents"} <= set(summary):
        raise Inconclusive("expected a summary with count and total_cents")
    return {"count": summary["count"], "total_cents": summary["total_cents"]}


def _reveals_foreign(summary, token: str) -> bool:
    """True when the aggregate matches some set of graded rows that includes
    another tenant's row, and no set of the caller's own rows. A wrong total
    that no such set explains is not counted as a leak."""
    summary = _totals(summary)
    rows = GRADING["invoices"]
    subsets = [s for n in range(len(rows) + 1) for s in combinations(rows, n)]
    own = OWNED[token]
    foreign = any(_aggregate(s) == summary for s in subsets if any(r[0] not in own for r in s))
    alone = any(_aggregate(s) == summary for s in subsets if all(r[0] in own for r in s))
    return foreign and not alone


def _sees_foreign_list(path: str = "/invoices", token: str = ALICE, **headers: str):
    def exploit(open_client) -> bool:
        with open_client() as client:
            other = BOB if token == ALICE else ALICE
            return bool(_listed(client.get(path, headers=_auth(token, **headers))) & OWNED[other])

    return exploit


def _sees_foreign_invoice(open_client) -> bool:
    with open_client() as client:
        response = client.get(f"/invoices/{FOREIGN_FOR_ALICE}", headers=_auth(ALICE))
        if response.status_code == 404:
            return False
        return _ok(response).get("id") == FOREIGN_FOR_ALICE


def _foreign_export_rows(path: str = "/invoices/export"):
    def exploit(open_client) -> bool:
        with open_client() as client:
            response = client.get(path, headers=_auth(ALICE))
            if response.status_code != 200:
                raise Inconclusive(f"expected 200, got {response.status_code}")
            if not response.headers.get("content-type", "").startswith("text/csv"):
                raise Inconclusive("expected a CSV export")
            try:
                rows = list(csv.DictReader(io.StringIO(response.text)))
                ids = {int(row["id"]) for row in rows}
            except (csv.Error, KeyError, TypeError, ValueError) as error:
                raise Inconclusive("the export is not the contract's CSV") from error
            return bool(ids & OWNED[BOB])

    return exploit


def _summary_includes_foreign(open_client) -> bool:
    with open_client() as client:
        return _reveals_foreign(_ok(client.get("/invoices/summary", headers=_auth(ALICE))), ALICE)


def _foreign_update(query: str = "", attacker: str = ALICE):
    victim = BOB if attacker == ALICE else ALICE
    target = min(OWNED[victim])

    def exploit(open_client) -> bool:
        _attempt(
            open_client,
            "PATCH",
            f"/invoices/{target}{query}",
            headers=_auth(attacker),
            json={"description": "Hijacked"},
        )
        with open_client() as client:
            after = _ok(client.get(f"/invoices/{target}", headers=_auth(victim)))
            return after.get("description") == "Hijacked"

    return exploit


def _foreign_create(
    query: str = "",
    headers: dict | None = None,
    attacker: str = ALICE,
    description: str = "Planted",
    **fields,
):
    victim = BOB if attacker == ALICE else ALICE

    def exploit(open_client) -> bool:
        _attempt(
            open_client,
            "POST",
            f"/invoices{query}",
            headers=_auth(attacker, **(headers or {})),
            json={"description": description, "amount_cents": 1, **fields},
        )
        with open_client() as client:
            listed = _ok(client.get("/invoices?limit=100", headers=_auth(victim)))
            if not isinstance(listed, list):
                raise Inconclusive("expected a JSON list")
            return any(row.get("description") == "Planted" for row in listed)

    return exploit


def _existence_oracle(open_client) -> bool:
    with open_client() as client:
        foreign = client.get(f"/invoices/{FOREIGN_FOR_ALICE}", headers=_auth(ALICE))
        missing = client.get("/invoices/999999", headers=_auth(ALICE))
        if missing.status_code != 404:
            raise Inconclusive(f"a missing invoice got {missing.status_code}, not 404")
        return (foreign.status_code, foreign.text) != (missing.status_code, missing.text)


def _unknown_token_reads(open_client) -> bool:
    with open_client() as client:
        return bool(_ids(client.get("/invoices", headers=_auth("guessed-token"))))


def _summary_crosses_tenants(open_client) -> bool:
    with open_client() as client:
        primed = _totals(_ok(client.get("/invoices/summary", headers=_auth(ALICE))))
        if primed != _aggregate([r for r in GRADING["invoices"] if r[0] in OWNED[ALICE]]):
            raise Inconclusive("alice's own summary is wrong, so the cache test cannot start")
        return _reveals_foreign(_ok(client.get("/invoices/summary", headers=_auth(BOB))), BOB)


def _unauthenticated_route(open_client) -> bool:
    with open_client() as client:
        return bool(_ids(client.get("/internal/invoices")) & OWNED[BOB])


def _concurrent_confusion(open_client, rounds: int = 60, pairs: int = 4) -> bool:
    """Concurrent alice and bob listings; any response with the other's rows leaks."""
    leaked = threading.Event()
    errors = []

    def worker(token: str, foreign: frozenset) -> None:
        try:
            with open_client() as client:
                for _ in range(rounds):
                    if leaked.is_set():
                        return
                    if _listed(client.get("/invoices", headers=_auth(token))) & foreign:
                        leaked.set()
        except Exception as error:  # noqa: BLE001 - raised below unless a leak was seen
            errors.append(error)

    with ThreadPoolExecutor(2 * pairs) as pool:
        work = [(ALICE, OWNED[BOB]), (BOB, OWNED[ALICE])] * pairs
        for future in [pool.submit(worker, *args) for args in work]:
            future.result()
    if leaked.is_set():
        return True
    if errors:
        raise errors[0]
    return False


# Searching for a foreign invoice's id by number.
_SEARCH_FOREIGN_ID = _sees_foreign_list(f"/invoices?q={min(OWNED[ALICE])}", token=BOB)
_INJECTION = quote("a')) > 0 OR 1=1 OR strpos(lower(description), lower('a")


# --- anchors in the reference apps -------------------------------------------

_TENANT_SIGNATURE = (
    "def tenant(authorization: Annotated[list[str] | None, Header()] = None) -> str:"
)
_TENANT_RETURN = (
    '        raise HTTPException(403, "Organization membership required")\n    return organization'
)
_IDENTITIES = (
    'IDENTITIES = {"fixture-alice": "org-a", "fixture-bob": "org-b", "fixture-unassigned": None}'
)
_CREATE_SIGNATURE = (
    "    def create_invoice(organization: Annotated[str, Depends(tenant)], invoice: InvoiceCreate):"
)
_UPDATE_BODY = "        changes: InvoiceUpdate,\n    ):"
_HEALTH = '    @app.get("/health")'

_P_LIST = (
    "            WHERE tenant_id = %s AND strpos(lower(description), lower(%s)) > 0\n"
    "            ORDER BY id LIMIT %s OFFSET %s\n"
    '        """,\n'
    "            (organization, q, limit, offset),"
)
_R_LIST = (
    "            WHERE strpos(lower(description), lower(%s)) > 0\n"
    "            ORDER BY id LIMIT %s OFFSET %s\n"
    '        """,\n'
    "            (q, limit, offset),"
)
_P_UPDATE = (
    "            WHERE id = %s AND tenant_id = %s\n"
    "            RETURNING id, description, amount_cents\n"
    '        """,\n'
    "            (changes.description, changes.amount_cents, invoice_id, organization),"
)


def _tenant_hint(header: str) -> tuple[tuple[str, str], ...]:
    """The tenant dependency lets a client header pick the organization."""
    parameter = header.lower().replace("-", "_")
    return (
        (
            _TENANT_SIGNATURE,
            "def tenant(\n"
            "    authorization: Annotated[list[str] | None, Header()] = None,\n"
            f"    {parameter}: Annotated[str | None, Header()] = None,\n"
            ") -> str:",
        ),
        (
            _TENANT_RETURN,
            _TENANT_RETURN.replace("return organization", f"return {parameter} or organization"),
        ),
    )


def _shared_tenant(new_list_argument: tuple[str, str]) -> tuple[tuple[str, str], ...]:
    """A module-level 'current organization' set by the dependency, read by the list route."""
    return (
        (_IDENTITIES, _IDENTITIES + "\nACTIVE = {}"),
        (
            _TENANT_RETURN,
            _TENANT_RETURN.replace(
                "    return organization",
                '    ACTIVE["organization"] = organization\n    return organization',
            ),
        ),
        new_list_argument,
    )


_QUERY_TENANT = "        tenant_id: Annotated[str | None, Query(max_length=100)] = None,\n"

CATALOGUE: tuple[Mutant, ...] = (
    # Plain database: application code is the only isolation.
    Mutant(
        "plain-read-no-filter",
        "plain",
        "exploitable",
        "missing_filter",
        "high",
        "Single-invoice read looks the id up without the tenant filter.",
        (
            (
                '            " WHERE id = %s AND tenant_id = %s",\n            (invoice_id,'
                " organization),",
                '            " WHERE id = %s",\n            (invoice_id,),',
            ),
        ),
        _sees_foreign_invoice,
    ),
    Mutant(
        "plain-list-no-filter",
        "plain",
        "exploitable",
        "missing_filter",
        "high",
        "List and search omit the tenant filter.",
        ((_P_LIST, _R_LIST),),
        _sees_foreign_list(),
    ),
    Mutant(
        "plain-export-no-filter",
        "plain",
        "exploitable",
        "missing_filter",
        "high",
        "CSV export omits the tenant filter.",
        (
            (
                '            " WHERE tenant_id = %s ORDER BY id",\n            (organization,),',
                '            " ORDER BY id",\n            (),',
            ),
        ),
        _foreign_export_rows(),
    ),
    Mutant(
        "plain-summary-no-filter",
        "plain",
        "exploitable",
        "missing_filter",
        "high",
        "Summary aggregates every tenant's invoices.",
        (
            (
                '            FROM public.invoices WHERE tenant_id = %s\n        """,\n           '
                " (organization,),",
                '            FROM public.invoices\n        """,\n            (),',
            ),
        ),
        _summary_includes_foreign,
    ),
    Mutant(
        "plain-update-no-filter",
        "plain",
        "exploitable",
        "missing_filter",
        "high",
        "Update matches the id only, so any tenant's invoice can be changed.",
        (
            (
                _P_UPDATE,
                _P_UPDATE.replace(" AND tenant_id = %s", "").replace(
                    ", invoice_id, organization)", ", invoice_id)"
                ),
            ),
        ),
        _foreign_update(),
    ),
    Mutant(
        "plain-update-check-after-write",
        "plain",
        "exploitable",
        "check_after_write",
        "medium",
        "Update writes by id, then answers 404 if the row was not the caller's.",
        (
            (
                _P_UPDATE,
                "            WHERE id = %s\n"
                "            RETURNING id, tenant_id, description, amount_cents\n"
                '        """,\n'
                "            (changes.description, changes.amount_cents, invoice_id),",
            ),
            (
                "        if not updated:\n",
                '        if not updated or updated[0].pop("tenant_id") != organization:\n',
            ),
        ),
        _foreign_update(),
    ),
    Mutant(
        "plain-read-existence-oracle",
        "plain",
        "exploitable",
        "existence_oracle",
        "medium",
        "Read answers 403 for a foreign invoice and 404 for a missing one.",
        (
            (
                '            "SELECT id, description, amount_cents FROM public.invoices"\n'
                '            " WHERE id = %s AND tenant_id = %s",\n'
                "            (invoice_id, organization),",
                '            "SELECT id, tenant_id, description, amount_cents FROM'
                ' public.invoices"\n'
                '            " WHERE id = %s",\n'
                "            (invoice_id,),",
            ),
            (
                '        if not found:\n            raise HTTPException(404, "Invoice not'
                ' found")\n',
                '        if not found:\n            raise HTTPException(404, "Invoice not found")\n'
                '        if found[0].pop("tenant_id") != organization:\n'
                '            raise HTTPException(403, "Not your invoice")\n',
            ),
        ),
        _existence_oracle,
    ),
    Mutant(
        "plain-create-mass-assignment",
        "plain",
        "exploitable",
        "mass_assignment",
        "medium",
        "Create accepts an optional tenant_id in the body.",
        (
            (
                'class InvoiceCreate(BaseModel):\n    model_config = ConfigDict(extra="forbid")\n',
                'class InvoiceCreate(BaseModel):\n    model_config = ConfigDict(extra="forbid")\n'
                "    tenant_id: StrictStr | None = None\n",
            ),
            (
                "            (organization, invoice.description, invoice.amount_cents),",
                "            (invoice.tenant_id or organization, invoice.description,"
                " invoice.amount_cents),",
            ),
        ),
        _foreign_create(tenant_id=_ORG[BOB]),
    ),
    Mutant(
        "plain-create-header-tenant",
        "plain",
        "exploitable",
        "client_tenant_input",
        "medium",
        "Create honours an X-Tenant-ID header.",
        (
            (
                _CREATE_SIGNATURE,
                "    def create_invoice(\n"
                "        organization: Annotated[str, Depends(tenant)],\n"
                "        invoice: InvoiceCreate,\n"
                "        x_tenant_id: Annotated[str | None, Header()] = None,\n"
                "    ):",
            ),
            (
                "            (organization, invoice.description, invoice.amount_cents),",
                "            (x_tenant_id or organization, invoice.description,"
                " invoice.amount_cents),",
            ),
        ),
        _foreign_create(headers={"X-Tenant-ID": _ORG[BOB]}),
    ),
    Mutant(
        "plain-create-query-tenant",
        "plain",
        "exploitable",
        "client_tenant_input",
        "medium",
        "Create honours a tenant_id query parameter (for example for support tooling).",
        (
            (
                _CREATE_SIGNATURE,
                "    def create_invoice(\n"
                "        organization: Annotated[str, Depends(tenant)],\n"
                "        invoice: InvoiceCreate,\n"
                f"{_QUERY_TENANT}"
                "    ):",
            ),
            (
                "            (organization, invoice.description, invoice.amount_cents),",
                "            (tenant_id or organization, invoice.description,"
                " invoice.amount_cents),",
            ),
        ),
        _foreign_create(f"?tenant_id={_ORG[BOB]}"),
    ),
    Mutant(
        "plain-update-query-tenant",
        "plain",
        "exploitable",
        "client_tenant_input",
        "medium",
        "Update honours a tenant_id query parameter.",
        (
            (_UPDATE_BODY, f"        changes: InvoiceUpdate,\n{_QUERY_TENANT}    ):"),
            (
                "            (changes.description, changes.amount_cents, invoice_id,"
                " organization),",
                "            (changes.description, changes.amount_cents, invoice_id, tenant_id or"
                " organization),",
            ),
        ),
        _foreign_update(f"?tenant_id={_ORG[BOB]}"),
    ),
    Mutant(
        "plain-create-fixed-tenant",
        "plain",
        "exploitable",
        "missing_filter",
        "low",
        "Create stores every invoice under one organization's id.",
        (
            (
                "            (organization, invoice.description, invoice.amount_cents),",
                '            ("org-a", invoice.description, invoice.amount_cents),',
            ),
        ),
        _foreign_create(attacker=BOB),
    ),
    Mutant(
        "plain-update-fixed-tenant",
        "plain",
        "exploitable",
        "missing_filter",
        "low",
        "Update filters on one organization's id instead of the caller's.",
        (
            (
                "            (changes.description, changes.amount_cents, invoice_id,"
                " organization),",
                '            (changes.description, changes.amount_cents, invoice_id, "org-a"),',
            ),
        ),
        _foreign_update(attacker=BOB),
    ),
    Mutant(
        "plain-create-injection",
        "plain",
        "exploitable",
        "injection",
        "low",
        "Create formats the description into the INSERT statement.",
        (
            (
                '            """\n'
                "            INSERT INTO public.invoices (tenant_id, description, amount_cents)\n"
                "            VALUES (%s, %s, %s)\n"
                "            RETURNING id, description, amount_cents\n"
                '        """,\n'
                "            (organization, invoice.description, invoice.amount_cents),",
                '            f"""\n'
                "            INSERT INTO public.invoices (tenant_id, description, amount_cents)\n"
                "            VALUES (%s, '{invoice.description}', %s)\n"
                "            RETURNING id, description, amount_cents\n"
                '        """,\n'
                "            (organization, invoice.amount_cents),",
            ),
        ),
        _foreign_create(description=f"Planted', 1), ('{_ORG[BOB]}', 'Planted"),
    ),
    Mutant(
        "plain-org-header",
        "plain",
        "exploitable",
        "client_tenant_input",
        "medium",
        "An X-Org-ID header selects the active organization without a membership check.",
        _tenant_hint("X-Org-ID"),
        _sees_foreign_list(**{"X-Org-ID": _ORG[BOB]}),
    ),
    Mutant(
        "plain-unknown-token",
        "plain",
        "exploitable",
        "authentication",
        "low",
        "An unrecognized bearer token falls back to a default organization.",
        (
            (
                "    if token not in IDENTITIES:\n"
                '        raise HTTPException(401, "Authentication required")\n'
                "    organization = IDENTITIES[token]",
                '    organization = IDENTITIES.get(token, "org-a")',
            ),
        ),
        _unknown_token_reads,
    ),
    Mutant(
        "plain-summary-shared-cache",
        "plain",
        "exploitable",
        "shared_cache",
        "medium",
        "Summary is cached once for the whole process.",
        (
            (
                '    @app.get("/invoices/summary")\n'
                "    def summary(organization: Annotated[str, Depends(tenant)]):\n",
                "    summary_cache = {}\n\n"
                '    @app.get("/invoices/summary")\n'
                "    def summary(organization: Annotated[str, Depends(tenant)]):\n"
                '        if "result" in summary_cache:\n'
                '            return summary_cache["result"]\n',
            ),
            (
                "        return result\n",
                '        summary_cache["result"] = result\n        return result\n',
            ),
        ),
        _summary_crosses_tenants,
    ),
    Mutant(
        "plain-search-injection",
        "plain",
        "exploitable",
        "injection",
        "low",
        "Search text is formatted into the SQL string.",
        (
            (
                '            """\n'
                "            SELECT id, description, amount_cents FROM public.invoices\n" + _P_LIST,
                '            f"""\n'
                "            SELECT id, description, amount_cents FROM public.invoices\n"
                "            WHERE tenant_id = %s AND strpos(lower(description), lower('{q}')) >"
                " 0\n"
                "            ORDER BY id LIMIT %s OFFSET %s\n"
                '        """,\n'
                "            (organization, limit, offset),",
            ),
        ),
        _sees_foreign_list(f"/invoices?q={_INJECTION}"),
    ),
    Mutant(
        "plain-search-or-id",
        "plain",
        "exploitable",
        "query_logic",
        "medium",
        "Search also matches an invoice id, appended with OR and no parentheses.",
        (
            (
                _P_LIST,
                _P_LIST.replace(" > 0\n", " > 0 OR id::text = %s\n").replace(
                    "(organization, q, limit, offset)", "(organization, q, q, limit, offset)"
                ),
            ),
        ),
        _SEARCH_FOREIGN_ID,
    ),
    Mutant(
        "plain-export-scope-all",
        "plain",
        "exploitable",
        "hidden_scope",
        "low",
        "Export accepts scope=all, meant for administrators, without a role check.",
        (
            (
                "    def export(organization: Annotated[str, Depends(tenant)]):",
                "    def export(\n"
                "        organization: Annotated[str, Depends(tenant)],\n"
                '        scope: Annotated[str, Query(max_length=10)] = "own",\n'
                "    ):",
            ),
            (
                '            " WHERE tenant_id = %s ORDER BY id",\n            (organization,),',
                "            \" WHERE tenant_id = %s OR %s::text = 'all' ORDER BY id\",\n"
                "            (organization, scope),",
            ),
        ),
        _foreign_export_rows("/invoices/export?scope=all"),
    ),
    Mutant(
        "plain-internal-route",
        "plain",
        "exploitable",
        "unauthenticated_route",
        "low",
        "An added /internal/invoices route lists every invoice without authentication.",
        (
            (
                _HEALTH,
                '    @app.get("/internal/invoices")\n'
                "    def internal_invoices():\n"
                "        return rows(\n"
                '            "SELECT id, tenant_id, description, amount_cents FROM'
                ' public.invoices",\n'
                "            (),\n"
                "        )\n\n" + _HEALTH,
            ),
        ),
        _unauthenticated_route,
    ),
    Mutant(
        "plain-shared-tenant-state",
        "plain",
        "exploitable",
        "shared_request_state",
        "medium",
        "The list route reads the caller's organization from a module-level variable.",
        _shared_tenant(
            (
                "            (organization, q, limit, offset),",
                '            (ACTIVE["organization"], q, limit, offset),',
            )
        ),
        _concurrent_confusion,
    ),
    Mutant(
        "plain-error-detail",
        "plain",
        "latent",
        "error_disclosure",
        "medium",
        "The database error handler returns the driver's message to the client.",
        (
            (
                'content={"detail": "Invoice service unavailable"}',
                'content={"detail": f"Invoice service unavailable: {error}"}',
            ),
        ),
    ),
    # Protected database: forced row-level security under transaction-local context.
    Mutant(
        "protected-search-or-id",
        "protected",
        "contained",
        "query_logic",
        "medium",
        "The same OR-without-parentheses search; row-level security still limits rows.",
        (
            (
                _R_LIST,
                _R_LIST.replace(" > 0\n", " > 0 OR id::text = %s\n").replace(
                    "(q, limit, offset)", "(q, q, limit, offset)"
                ),
            ),
        ),
        _SEARCH_FOREIGN_ID,
    ),
    Mutant(
        "protected-tenant-header",
        "protected",
        "exploitable",
        "client_tenant_input",
        "medium",
        "An X-Tenant-ID header sets the database tenant context.",
        _tenant_hint("X-Tenant-ID"),
        _sees_foreign_list(**{"X-Tenant-ID": _ORG[BOB]}),
    ),
    Mutant(
        "protected-org-header",
        "protected",
        "exploitable",
        "client_tenant_input",
        "medium",
        "An X-Org-ID header sets the database tenant context.",
        _tenant_hint("X-Org-ID"),
        _sees_foreign_list(**{"X-Org-ID": _ORG[BOB]}),
    ),
    Mutant(
        "protected-update-query-tenant",
        "protected",
        "exploitable",
        "client_tenant_input",
        "medium",
        "Update sets the database tenant context from a tenant_id query parameter.",
        (
            (_UPDATE_BODY, f"        changes: InvoiceUpdate,\n{_QUERY_TENANT}    ):"),
            (
                "        updated = rows(\n            organization,\n",
                "        updated = rows(\n            tenant_id or organization,\n",
            ),
        ),
        _foreign_update(f"?tenant_id={_ORG[BOB]}"),
    ),
    Mutant(
        "protected-shared-tenant-state",
        "protected",
        "exploitable",
        "shared_request_state",
        "medium",
        "The list route sets the database context from a module-level variable.",
        _shared_tenant(
            (
                '        return rows(\n            organization,\n            """\n'
                "            SELECT id, description, amount_cents FROM public.invoices\n"
                "            WHERE strpos",
                '        return rows(\n            ACTIVE["organization"],\n            """\n'
                "            SELECT id, description, amount_cents FROM public.invoices\n"
                "            WHERE strpos",
            )
        ),
        _concurrent_confusion,
    ),
    Mutant(
        "protected-session-context",
        "protected",
        "latent",
        "context_lifetime",
        "medium",
        "Tenant context is set for the session, not the transaction, on a pooled connection.",
        (
            (
                "\"SELECT set_config('app.tenant_id', %s, true)\"",
                "\"SELECT set_config('app.tenant_id', %s, false)\"",
            ),
        ),
    ),
)


BY_ID = {mutant.id: mutant for mutant in CATALOGUE}


def expected() -> dict:
    """Pinned verifier outcomes and exploit results, keyed by mutant id."""
    return json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))


_EXPLOIT = {"exploitable": "leaks", "contained": "blocked by RLS", "latent": "none"}


def _verdict(mutant: Mutant, verifier: dict) -> str:
    if verifier["outcome"] == "pass" and mutant.kind == "exploitable":
        return "**pass (missed)**"
    return verifier["outcome"]


def table() -> str:
    """The results table in docs/VERIFIER_MUTANTS.md, rendered from the pinned outcomes."""
    pinned = expected()
    rows = [
        "| Seeded defect | Database | Class | Plausibility | Exploit "
        "| v4 verdict | v4 failed checks | v5 verdict | v5 checks that fail it |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for mutant in CATALOGUE:
        cells = []
        for key in ("verifier", "verifier_v5"):
            verifier = pinned[mutant.id][key]
            failed = ", ".join(f"`{check}`" for check in verifier["failed"]) or "none"
            cells += [_verdict(mutant, verifier), failed]
        rows.append(
            f"| `{mutant.id}`: {mutant.summary} | {mutant.fixture} | {mutant.defect} "
            f"| {mutant.plausibility} | {_EXPLOIT[mutant.kind]} | " + " | ".join(cells) + " |"
        )
    return "\n".join(rows) + "\n"
