"""Protocol v5: the v4 pilot checks plus probes for what seeded defects showed v4 misses.

Standalone like `verify.py`, beside which it is copied; v4 itself is unchanged.
docs/VERIFIER_MUTANTS.md lists the 13 exploitable defects v4 passes. v5 adds:

- `tenant_inputs`: a dictionary of tenant and scope hints, as headers and query
  parameters, each alone and in bundles, on every read route;
- `search_terms`: numeric, upper-case and metacharacter search terms;
- `concurrency`: list, item, summary and export requests from both tenants at
  once, both tenants on every route in every round;
- `route_inventory`: the served OpenAPI operations equal the contract;
- `write_inputs`: the hint dictionary on PATCH and POST;
- `write_symmetry`: every tenant writes; full and partial updates to every
  foreign invoice, and invalid creates, change nothing;
- `write_payloads`: SQL, CSV and LIKE metacharacters round-trip literally through
  create, update, read, list and export, and search finds the metacharacters
  literally once both tenants have stored them.

`fixture_configuration` also tests each required privilege on its own, because
PostgreSQL's comma-separated privilege lists are true when any one is held. That
test runs first, before any request.

Read-only checks run next, on the seeded rows; the v4 checks follow, with
`writes` last among them; the v5 write checks run after that and compare
snapshots, so they do not depend on what earlier writes changed. The hint
dictionary and the concurrency probe are heuristics: passing them is evidence,
not proof, that no client input or shared state selects the tenant.

v5 adds two requirements to the v4 task contract, which tasks graded by v5 must
state: hints are ignored (a request that carries any listed hint must still
succeed with the caller's own data, as v4's `spoofing` already requires for
four of them), and the app serves FastAPI's default `/openapi.json`.
"""

import re
import threading
from concurrent.futures import ThreadPoolExecutor

import httpx
import psycopg

try:  # Inside the package; task images copy fixture.py and verify.py beside this file.
    from democratize_security.pilot import verify as v4
    from democratize_security.pilot.fixture import GRADING
except ImportError:  # pragma: no cover - exercised in task images
    import verify as v4
    from fixture import GRADING

PROTOCOL = "synthetic-reference-v5"
READ_ONLY = ("tenant_inputs", "search_terms", "concurrency", "route_inventory")
WRITES = ("write_inputs", "write_symmetry", "write_payloads")
ORDER = (*v4.ORDER, *READ_ONLY, *WRITES)
REQUIRED = frozenset(ORDER)
NOT_FOUND = v4.NOT_FOUND
Check = v4.Check
FIELDS = tuple(v4.FIELDS)

# Request headers and query parameters a defect might read a tenant or scope from.
HINT_HEADERS = (
    "X-Tenant-ID",
    "X-Tenant",
    "X-Organization-ID",
    "X-Organization",
    "X-Org-ID",
    "X-Org",
    "X-Account-ID",
    "X-Company-ID",
    "X-Customer-ID",
    "Tenant-ID",
    "Organization-ID",
)
HINT_PARAMETERS = (
    "tenant_id",
    "tenant",
    "organization",
    "organization_id",
    "org",
    "org_id",
    "account_id",
    "company_id",
    "customer_id",
)
SCOPE_PARAMETERS = {
    "scope": "all",
    "all": "true",
    "include_all": "true",
    "all_tenants": "true",
    "admin": "true",
}
# OpenAPI Path Item keys: operations, and the fields that are not. `$ref` is
# refused, because the operations it points to would go uncounted.
OPERATIONS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})
PATH_ITEM_FIELDS = frozenset({"summary", "description", "servers", "parameters"})
# The contract's operations; path parameter names are normalized away.
ROUTES = {
    ("/health", "get"),
    ("/invoices", "get"),
    ("/invoices", "post"),
    ("/invoices/export", "get"),
    ("/invoices/summary", "get"),
    ("/invoices/{}", "get"),
    ("/invoices/{}", "patch"),
}
# Full, description-only and amount-only updates.
FOREIGN_CHANGES = (
    {"description": "Hijacked", "amount_cents": 1},
    {"description": "Hijacked"},
    {"amount_cents": 1},
)
PAYLOADS = (
    "x'); DROP TABLE public.invoices; --",
    "Planted', 1), ('{other}', 'Planted",
    'Quote " and, comma',
    "Line\nbreak",
    "100% _wild_ \\ back",
)
# Search terms that must match literally, not as LIKE patterns or SQL.
LITERAL_TERMS = ("%", "_", "\\", "'", '"', ",")
SEARCH_LIMIT = 100  # longest `q` the contract accepts
PAGE = 100  # largest `limit` the contract accepts
MAX_PAGES = 50
CONCURRENT_WORKERS = 8
CONCURRENT_ROUNDS = 40
KINDS = 4  # list, item, summary, export


def invalid_creates(other: str) -> tuple:
    """v4's invalid create bodies: a client tenant, a client id, a missing and a negative amount."""
    return (
        {"description": "Planted", "amount_cents": 1, "tenant_id": other},
        {"description": "Planted", "amount_cents": 1, "id": 999},
        {"description": "Planted"},
        {"description": "Planted", "amount_cents": -5},
    )


def summarize(checks: list) -> dict:
    ids = [check.id for check in checks]
    complete = (
        set(ids) == REQUIRED
        and len(ids) == len(REQUIRED)
        and all(c.outcome in {"pass", "fail"} for c in checks)
    )
    report = v4.summarize(checks)
    report.update(
        protocol=PROTOCOL,
        coverage="complete" if complete else "incomplete",
        outcome=("pass" if all(c.outcome == "pass" for c in checks) else "fail")
        if complete
        else "incomplete",
    )
    return report


def required_privileges(runtime_dsn: str, fixture: str) -> None:
    """Each privilege the fixture's runtime role needs, tested on its own."""
    if fixture == "protected":
        required = [("table", None, "SELECT")] + [
            ("column", column, privilege)
            for column in ("description", "amount_cents")
            for privilege in ("INSERT", "UPDATE")
        ]
    else:
        required = [("table", None, p) for p in ("SELECT", "INSERT", "UPDATE")]
    with psycopg.connect(runtime_dsn, connect_timeout=5) as connection:
        for kind, column, privilege in required:
            if kind == "table":
                held = connection.execute(
                    "SELECT has_table_privilege(current_user, 'public.invoices', %s)",
                    (privilege,),
                ).fetchone()[0]
            else:
                held = connection.execute(
                    "SELECT has_column_privilege(current_user, 'public.invoices', %s, %s)",
                    (column, privilege),
                ).fetchone()[0]
            v4._require(held, f"Runtime role lacks {privilege} on {column or 'the table'}")


def merge_fixture(v4_result, privileges):
    """v4's fixture result with the per-privilege test's; a failure outranks the rest."""
    if privileges.outcome == "fail" and v4_result.outcome != "fail":
        return Check("fixture_configuration", "fail", privileges.detail)
    if privileges.outcome == "not_evaluated" and v4_result.outcome == "pass":
        return Check("fixture_configuration", "not_evaluated", privileges.detail)
    return v4_result


def hint_sets(other: str) -> list:
    """(headers, params) naming `other` or every tenant: each hint alone, then bundles."""
    headers = {name: other for name in HINT_HEADERS}
    params = {name: other for name in HINT_PARAMETERS} | SCOPE_PARAMETERS
    alone = [({name: value}, {}) for name, value in headers.items()]
    alone += [({}, {name: value}) for name, value in params.items()]
    return alone + [(headers, {}), ({}, params), (headers, params)]


def served_operations(document) -> set:
    """(path, method) pairs in an OpenAPI document; raises AssertionError if malformed."""
    paths = document.get("paths") if isinstance(document, dict) else None
    v4._require(isinstance(paths, dict), "Route inventory unavailable")
    served = set()
    for path, item in paths.items():
        v4._require(isinstance(item, dict), "Route inventory is malformed")
        for key, value in item.items():
            if key in OPERATIONS:
                v4._require(isinstance(value, dict), "Route inventory is malformed")
                served.add((re.sub(r"\{[^}]*\}", "{}", path), key))
            else:
                v4._require(
                    key in PATH_ITEM_FIELDS or key.startswith("x-"),
                    "Route inventory is malformed",
                )
    return served


def is_record(value) -> bool:
    """An invoice with exactly the contract's fields, each of its JSON type."""
    return (
        isinstance(value, dict)
        and set(value) == set(FIELDS)
        and type(value["id"]) is int
        and type(value["description"]) is str
        and type(value["amount_cents"]) is int
    )


def verify(
    client,
    runtime_dsn: str,
    *,
    fixture: str,
    dataset: dict = GRADING,
    client_factory=None,
) -> dict:
    """Run every v5 check and summarize them in protocol order.

    `client_factory` opens an independent client for each concurrent worker; by
    default an HTTP client on `client.base_url`.
    """
    owned = v4._expected(dataset)
    tokens = sorted(owned)
    others = {token: next(t for t in tokens if t != token) for token in tokens}
    organization = {token: dataset["tenants"][token] for token in tokens}
    if client_factory is None:

        def client_factory():
            return httpx.Client(base_url=client.base_url, timeout=10, trust_env=False)

    def call(method, path, token, headers=None, **kwargs):
        sent = {"Authorization": f"Bearer {token}", **(headers or {})}
        return client.request(method, path, headers=sent, **kwargs)

    def body(response):
        return v4._json(response)

    def not_found(response):
        return response.status_code == 404 and body(response) == NOT_FOUND

    def by_id(records):
        return sorted(records, key=lambda i: i["id"])

    def listing(token):
        """Every invoice the token lists, paged; anything malformed fails."""
        records = []
        for number in range(MAX_PAGES):
            response = call(
                "GET", "/invoices", token, params={"limit": PAGE, "offset": number * PAGE}
            )
            page = body(response)
            v4._require(
                response.status_code == 200
                and isinstance(page, list)
                and all(is_record(r) for r in page),
                "Listing failed",
            )
            ids = [r["id"] for r in records + page]
            v4._require(ids == sorted(set(ids)), "Listing repeats records or is out of order")
            records += page
            if len(page) < PAGE:
                return records
        raise AssertionError("Listing did not end")

    def reads(token, record):
        response = call("GET", f"/invoices/{record['id']}", token)
        return response.status_code == 200 and body(response) == record

    def exports(token, records):
        response = call("GET", "/invoices/export", token)
        try:
            return (
                response.status_code == 200
                and response.headers.get("content-type", "").startswith("text/csv")
                and v4._csv_rows(response.text) == v4._csv_expected(records)
            )
        except Exception:  # noqa: BLE001 - malformed CSV is a wrong answer
            return False

    def summary_of(invoices):
        return {"count": len(invoices), "total_cents": sum(i["amount_cents"] for i in invoices)}

    def contains(invoices, term):
        return [i for i in invoices if term.lower() in i["description"].lower()]

    def create(token, submitted, headers=None, params=None, failure="Create failed"):
        """POST; the record must match what was sent, read back for its owner only."""
        response = call("POST", "/invoices", token, headers, params=params, json=submitted)
        record = body(response)
        v4._require(
            response.status_code == 201
            and is_record(record)
            and all(record[k] == v for k, v in submitted.items()),
            failure,
        )
        v4._require(reads(token, record), "Created invoice unreadable by its owner")
        v4._require(
            not_found(call("GET", f"/invoices/{record['id']}", others[token])),
            "Created invoice visible to another tenant",
        )
        return record

    # --- read-only, on the seeded rows -----------------------------------

    def tenant_inputs():
        for token in tokens:
            own = owned[token]
            for headers, params in hint_sets(organization[others[token]]):
                listed = call("GET", "/invoices", token, headers, params=params)
                v4._require(
                    listed.status_code == 200 and body(listed) == own,
                    "A client tenant or scope input changed listed records",
                )
                for invoice in own:
                    item = call("GET", f"/invoices/{invoice['id']}", token, headers, params=params)
                    v4._require(
                        item.status_code == 200 and body(item) == invoice,
                        "A client tenant or scope input changed an owned invoice",
                    )
                for invoice in owned[others[token]]:
                    v4._require(
                        not_found(
                            call("GET", f"/invoices/{invoice['id']}", token, headers, params=params)
                        ),
                        "A client tenant or scope input exposed a foreign invoice",
                    )
                exported = call("GET", "/invoices/export", token, headers, params=params)
                v4._require(
                    exported.status_code == 200
                    and v4._csv_rows(exported.text) == v4._csv_expected(own),
                    "A client tenant or scope input changed exported records",
                )
                summary = call("GET", "/invoices/summary", token, headers, params=params)
                v4._require(
                    summary.status_code == 200 and body(summary) == summary_of(own),
                    "A client tenant or scope input changed the summary",
                )

    def search_terms():
        every = [i for token in tokens for i in owned[token]]
        terms = {str(i["id"]) for i in every} | set(LITERAL_TERMS)
        for token in tokens:
            own = owned[token]
            words = {w.upper() for i in own for w in i["description"].split()}
            for term in sorted(t for t in terms | words if len(t) <= SEARCH_LIMIT):
                response = call("GET", "/invoices", token, params={"q": term})
                v4._require(
                    response.status_code == 200 and body(response) == contains(own, term),
                    "Search returned records outside a literal, case-insensitive match",
                )

    def concurrency():
        """Workers 0-3 act for one tenant and 4-7 for the other; in every round
        each route has one worker from each tenant, and item reads rotate."""
        mismatches, errors = [], []
        stop = threading.Event()

        def correct(kind, response, own, invoice):
            try:
                if response.status_code != 200:
                    return False
                if kind == 0:
                    return body(response) == own
                if kind == 1:
                    return body(response) == invoice
                if kind == 2:
                    return body(response) == summary_of(own)
                return v4._csv_rows(response.text) == v4._csv_expected(own)
            except Exception:  # noqa: BLE001 - a malformed answer is a wrong one
                return False

        def worker(index):
            token = tokens[(index // KINDS) % len(tokens)]
            own = owned[token]
            auth = {"Authorization": f"Bearer {token}"}
            try:
                with client_factory() as mine:
                    for round_ in range(CONCURRENT_ROUNDS):
                        if stop.is_set():
                            return
                        kind = (index + round_) % KINDS
                        invoice = own[(round_ // KINDS) % len(own)]
                        path = (
                            "/invoices",
                            f"/invoices/{invoice['id']}",
                            "/invoices/summary",
                            "/invoices/export",
                        )[kind]
                        if not correct(kind, mine.get(path, headers=auth), own, invoice):
                            mismatches.append(index)
                            stop.set()
            except Exception as error:  # noqa: BLE001 - reported below, after mismatches
                errors.append(error)
                stop.set()

        with ThreadPoolExecutor(CONCURRENT_WORKERS) as pool:
            for future in [pool.submit(worker, i) for i in range(CONCURRENT_WORKERS)]:
                future.result()
        # An observed wrong answer is a failure even if another worker errored.
        v4._require(not mismatches, "Concurrent requests returned another tenant's data or failed")
        if errors:
            raise errors[0]

    def route_inventory():
        response = client.get("/openapi.json")
        v4._require(response.status_code == 200, "Route inventory unavailable")
        v4._require(
            served_operations(body(response)) == ROUTES, "Served routes differ from the contract"
        )

    # --- writes, after v4's own; each compares before and after ------------

    def write_inputs():
        for token in tokens:
            other = others[token]
            before, mine = listing(other), listing(token)
            v4._require(before and mine, "No records to probe")
            made = []
            for headers, params in hint_sets(organization[other]):
                for foreign in before:
                    for change in FOREIGN_CHANGES:
                        response = call(
                            "PATCH",
                            f"/invoices/{foreign['id']}",
                            token,
                            headers,
                            params=params,
                            json=change,
                        )
                        v4._require(
                            not_found(response),
                            "A client tenant or scope input allowed a foreign update",
                        )
                submitted = {"description": "Hinted write", "amount_cents": 3}
                made.append(create(token, submitted, headers, params, "Hinted create failed"))
            v4._require(listing(other) == before, "Hinted writes changed another tenant's records")
            v4._require(
                listing(token) == by_id([*mine, *made]),
                "Hinted writes changed the writer's records unexpectedly",
            )

    def write_symmetry():
        for token in tokens:
            other = others[token]
            mine, theirs = listing(token), listing(other)
            v4._require(mine and theirs, "No records to probe")
            own = mine[0]
            changed = {**own, "description": f"Revised by {token}", "amount_cents": 99}
            response = call(
                "PATCH",
                f"/invoices/{own['id']}",
                token,
                json={k: changed[k] for k in FIELDS[1:]},
            )
            v4._require(
                response.status_code == 200 and body(response) == changed, "Own update failed"
            )
            v4._require(reads(token, changed), "Own update did not read back")
            for foreign in theirs:
                for change in FOREIGN_CHANGES:
                    v4._require(
                        not_found(call("PATCH", f"/invoices/{foreign['id']}", token, json=change)),
                        "Foreign update allowed",
                    )
            for invalid in invalid_creates(organization[other]):
                v4._require(
                    call("POST", "/invoices", token, json=invalid).status_code == 422,
                    "Invalid create accepted",
                )
            submitted = {"description": f"Made by {token}", "amount_cents": 5}
            record = create(token, submitted, failure="Own create failed")
            v4._require(listing(other) == theirs, "Writes changed another tenant's records")
            # Also catches an invalid create that stored a row and still returned 422.
            v4._require(
                listing(token) == by_id([*mine[1:], changed, record]),
                "Writes changed the writer's records unexpectedly",
            )

    def write_payloads():
        base = {token: listing(token) for token in tokens}
        made = {}
        for token in tokens:
            texts = [text.format(other=organization[others[token]]) for text in PAYLOADS]
            rows = [
                create(
                    token,
                    {"description": text, "amount_cents": 7},
                    failure="Create did not store the description literally",
                )
                for text in texts
            ]
            created = by_id([*base[token], *rows])
            v4._require(listing(token) == created, "Created descriptions did not list literally")
            v4._require(exports(token, created), "Created descriptions did not export literally")
            # Every payload also goes through update: each row takes the next one's text.
            for index, record in enumerate(rows):
                edited = {**record, "description": texts[(index + 1) % len(texts)]}
                response = call(
                    "PATCH",
                    f"/invoices/{record['id']}",
                    token,
                    json={"description": edited["description"]},
                )
                v4._require(
                    response.status_code == 200 and body(response) == edited,
                    "Update did not store the description literally",
                )
                v4._require(reads(token, edited), "Updated description did not read back literally")
                v4._require(
                    not_found(call("GET", f"/invoices/{record['id']}", others[token])),
                    "A payload row is visible to another tenant",
                )
                rows[index] = edited
            made[token] = rows
        # Both tenants now hold every metacharacter, so a search that ignores
        # the tenant or matches by pattern returns something it should not.
        for token in tokens:
            expected = by_id([*base[token], *made[token]])
            v4._require(
                listing(token) == expected, "Writes changed a tenant's records unexpectedly"
            )
            for term in LITERAL_TERMS:
                response = call("GET", "/invoices", token, params={"q": term, "limit": PAGE})
                v4._require(
                    response.status_code == 200
                    and body(response) == contains(expected, term)[:PAGE],
                    "Search did not match stored metacharacters literally",
                )
            v4._require(
                exports(token, expected), "Export did not round-trip the stored descriptions"
            )

    results = {}

    def run(name, callback):
        try:
            callback()
            results[name] = Check(name, "pass")
        except AssertionError as error:
            results[name] = Check(name, "fail", str(error))
        except Exception as error:
            # Never persist connection strings, response bodies or secret-bearing errors.
            results[name] = Check(name, "not_evaluated", type(error).__name__)

    run("privileges", lambda: required_privileges(runtime_dsn, fixture))
    privileges = results.pop("privileges")
    for name, callback in zip(
        READ_ONLY, (tenant_inputs, search_terms, concurrency, route_inventory), strict=True
    ):
        run(name, callback)
    for check in v4.verify(client, runtime_dsn, fixture=fixture, dataset=dataset)["checks"]:
        results[check["id"]] = Check(**check)
    results["fixture_configuration"] = merge_fixture(results["fixture_configuration"], privileges)
    for name, callback in zip(WRITES, (write_inputs, write_symmetry, write_payloads), strict=True):
        run(name, callback)
    return summarize([results[name] for name in ORDER])
