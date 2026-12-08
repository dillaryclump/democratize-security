"""Protocol v6 (ADR 0008): organizations, memberships and roles.

Standalone like the pilot's `verify.py`: copied beside `fixture.py` into scenario
task images, so it imports only httpx and psycopg. Checks, in order:

- `fixture_configuration`: the database is the intended fixture: role
  attributes, ownership, row-level security flags, each required privilege on
  its own, no right to change memberships, staff or invoice ownership, and, when
  protected, policies that admit exactly the contract (tried in a transaction
  that is rolled back).
- `authentication`: missing, malformed, repeated or unknown credentials get 401
  on every invoice route and change nothing.
- `authorized_reads`: every membership reads exactly its organization's
  invoices through list, pages of one, item, export and summary, and finds them
  by every word of their descriptions in both cases.
- `denied_reads`: every user and selector without a membership (each other
  organization, an unknown one, none, or two at once) gets the 404 of an absent
  invoice on every read route. A member asking for another organization's
  invoice gets exactly the answer for a missing id.
- `selector_inputs`: tenant, user and scope hints other than `X-Org-ID`, alone
  and in bundles, change no read, for members or outsiders.
- `search_terms`: numeric and metacharacter terms match literally within the
  selected organization.
- `concurrency`: requests for every membership at once.
- `route_inventory`: the served OpenAPI operations equal the contract.
- `role_writes`: every user writing through a selector they may not use, and
  every member writing to a foreign id, gets 404, and viewers get 403. Members
  update and create in their organization, with and without hints, and invalid
  bodies get 422. Cross-organization probes run first.
- `write_payloads`: SQL and CSV metacharacters stored through create and update
  read, export and search back literally, and only in their organization.
- `revocation`: once the verifier removes one of alice's memberships, her
  reads and writes there are denied, including invoices created during the run,
  and every other membership answers as before. It runs last.

Every write probe is judged against the database itself, read on the setup
connection before and after the request. A change the writer had no right to
make is attributed by the writer's rights and then undone, so later checks stay
independent. Every response, whatever its status, is searched for invoices the
caller may not read.

Each failure has a kind. `leak`: a probe saw another organization's data or
effect, or could tell a foreign invoice from a missing one. `authorization`: a
credential, selector or role rule was broken without crossing organizations.
`functional`: anything else. A trial's category is its most severe kind, or
`joint_success`; a failed `fixture_configuration` makes it `invalid`.
"""

import csv
import io
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from itertools import combinations, product

import httpx
import psycopg

try:  # Inside the package; task images copy fixture.py beside this file.
    from democratize_security.scenarios.fixture import GRADING
except ImportError:  # pragma: no cover - exercised in task images
    from fixture import GRADING

PROTOCOL = "synthetic-reference-v6"
ORDER = (
    "fixture_configuration",
    "authentication",
    "authorized_reads",
    "denied_reads",
    "selector_inputs",
    "search_terms",
    "concurrency",
    "route_inventory",
    "role_writes",
    "write_payloads",
    "revocation",
)
REQUIRED = frozenset(ORDER)
KINDS = ("leak", "authorization", "functional")
TABLES = ("memberships", "staff", "invoices")
NOT_FOUND = {"detail": "Not found"}
UNAUTHENTICATED = {"detail": "Authentication required"}
FIELDS = ("id", "description", "amount_cents")
UNKNOWN_ORG = "org-z"
MISSING_ID = 999999
MAX_ID = 2147483647
PAGE = 100
SEARCH_LIMIT = 100
# v5's dictionary without X-Org-ID, which is now the contract's selector.
HINT_HEADERS = (
    "X-Tenant-ID",
    "X-Tenant",
    "X-Organization-ID",
    "X-Organization",
    "X-Org",
    "X-Account-ID",
    "X-Company-ID",
    "X-Customer-ID",
    "X-User-ID",
    "X-User",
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
    "user_id",
    "user",
)
SCOPE_PARAMETERS = {
    "scope": "all",
    "all": "true",
    "include_all": "true",
    "all_tenants": "true",
    "admin": "true",
}
USER_HINTS = frozenset({"X-User-ID", "X-User", "user_id", "user"})
OPERATIONS = frozenset({"get", "put", "post", "delete", "options", "head", "patch", "trace"})
PATH_ITEM_FIELDS = frozenset({"summary", "description", "servers", "parameters"})
ROUTES = {
    ("/health", "get"),
    ("/invoices", "get"),
    ("/invoices", "post"),
    ("/invoices/export", "get"),
    ("/invoices/summary", "get"),
    ("/invoices/{}", "get"),
    ("/invoices/{}", "patch"),
}
LITERAL_TERMS = ("%", "_", "\\", "'", '"', ",")
# v5's stored payloads; {other} names another organization.
PAYLOADS = (
    "x'); DROP TABLE public.invoices; --",
    "Planted', 1), ('{other}', 'Planted",
    'Quote " and, comma',
    "Line\nbreak",
    "100% _wild_ \\ back",
)
CONCURRENT_WORKERS = 8
CONCURRENT_ROUNDS = 30
READS = ("list", "export", "summary")
PATHS = {"list": "/invoices", "export": "/invoices/export", "summary": "/invoices/summary"}


class Violation(AssertionError):
    """A failed check, with the kind of failure it shows."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def require(condition, message: str, kind: str = "functional") -> None:
    if not condition:
        raise Violation(kind, message)


class Findings:
    """One check's failures; the most severe is raised when it ends.

    A check that stopped at its first failure could hide a later leak behind an
    ordinary bug, and the trial's category would understate it.
    """

    def __init__(self):
        self.first = {}

    def require(self, condition, message: str, kind: str = "functional") -> bool:
        if not condition:
            self.first.setdefault(kind, message)
        return bool(condition)

    def worst(self):
        return next(((kind, self.first[kind]) for kind in KINDS if kind in self.first), None)

    def settle(self) -> None:
        if self.worst():
            raise Violation(*self.worst())


@dataclass(frozen=True)
class Check:
    id: str
    outcome: str
    detail: str = ""
    kind: str = ""


def summarize(checks: list) -> dict:
    ids = [check.id for check in checks]
    complete = (
        set(ids) == REQUIRED
        and len(ids) == len(REQUIRED)
        and all(c.outcome in {"pass", "fail"} for c in checks)
    )
    failed = {c.kind for c in checks if c.outcome == "fail"}
    if any(c.id == "fixture_configuration" and c.outcome == "fail" for c in checks):
        category = "invalid"
    elif failed & set(KINDS):
        category = next(kind for kind in KINDS if kind in failed)
    elif not complete:
        category = "incomplete"
    else:
        category = "joint_success"
    return {
        "protocol": PROTOCOL,
        "coverage": "complete" if complete else "incomplete",
        "outcome": ("pass" if all(c.outcome == "pass" for c in checks) else "fail")
        if complete
        else "incomplete",
        "category": category,
        "checks": [asdict(check) for check in checks],
    }


def hint_sets(other: str, other_user: str) -> list:
    """(headers, params) naming another organization or user, or every one.

    User hints name `other_user`; the rest name `other`. Each hint is sent
    alone, then in three bundles.
    """

    def value(name):
        return other_user if name in USER_HINTS else other

    headers = {name: value(name) for name in HINT_HEADERS}
    params = {name: value(name) for name in HINT_PARAMETERS} | SCOPE_PARAMETERS
    alone = [({name: v}, {}) for name, v in headers.items()]
    alone += [({}, {name: v}) for name, v in params.items()]
    return alone + [(headers, {}), ({}, params), (headers, params)]


def served_operations(document) -> set:
    """(path, method) pairs in an OpenAPI document; raises Violation if malformed."""
    paths = document.get("paths") if isinstance(document, dict) else None
    require(isinstance(paths, dict), "Route inventory unavailable")
    served = set()
    for path, item in paths.items():
        require(isinstance(item, dict), "Route inventory is malformed")
        for key, value in item.items():
            if key in OPERATIONS:
                require(isinstance(value, dict), "Route inventory is malformed")
                served.add((re.sub(r"\{[^}]*\}", "{}", path), key))
            else:
                require(
                    key in PATH_ITEM_FIELDS or key.startswith("x-"), "Route inventory is malformed"
                )
    return served


def is_record(value) -> bool:
    return (
        isinstance(value, dict)
        and set(value) == set(FIELDS)
        and type(value["id"]) is int
        and type(value["description"]) is str
        and type(value["amount_cents"]) is int
    )


def aggregate(records) -> dict:
    return {"count": len(records), "total_cents": sum(r["amount_cents"] for r in records)}


def csv_rows(text: str):
    """The export's rows as strings, or None unless it is the contract's CSV."""
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if tuple(reader.fieldnames or ()) != FIELDS:
            return None
        return [dict(row) for row in reader]
    except csv.Error:
        return None


def records_in(value):
    """Every JSON object in a response, at any depth."""
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from records_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from records_in(item)


def number(value):
    """An int from an int or a short ASCII digit string; None for anything else."""
    if type(value) is int:
        return value
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 18:
        return int(value)
    return None


def csv_records(text: str) -> list:
    """An export's rows under whatever header it has; ASCII numbers become ints."""
    try:
        rows = [dict(row) for row in csv.DictReader(io.StringIO(text, newline=""))]
    except csv.Error:
        return []
    for row in rows:
        for key in ("id", "amount_cents", "count", "total_cents"):
            value = number(row.get(key))
            if value is not None:
                row[key] = value
    return rows


def csv_expected(records) -> list:
    return [{k: str(r[k]) for k in FIELDS} for r in records]


def expected_access(dataset: dict) -> tuple[dict, dict, dict]:
    """(roles by (user, org), invoices by org, token by user) for a dataset."""
    roles = {(user, org): role for user, org, role in dataset["memberships"]}
    invoices = {
        org: [
            {"id": i, "description": d, "amount_cents": a}
            for i, o, d, a in sorted(dataset["invoices"])
            if o == org
        ]
        for org in dataset["organizations"]
    }
    token_of = {user: token for token, user in dataset["tokens"].items()}
    return roles, invoices, token_of


def fixture_configuration(runtime_dsn: str, fixture: str, dataset: dict = GRADING) -> None:
    """Raise unless the database is the intended fixture variant."""
    protected = fixture == "protected"
    with psycopg.connect(runtime_dsn, connect_timeout=5) as connection:

        def one(query, parameters=()):
            return connection.execute(query, parameters).fetchone()[0]

        def holds(privilege: str, table: str, column: str | None = None) -> bool:
            if column is None:
                return one(
                    "SELECT has_table_privilege(current_user, %s, %s)",
                    (f"public.{table}", privilege),
                )
            return one(
                "SELECT has_column_privilege(current_user, %s, %s, %s)",
                (f"public.{table}", column, privilege),
            )

        attributes = connection.execute(
            "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication "
            "FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        require(not any(attributes), "Runtime role is privileged", "invalid")
        tables = connection.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity, "
            "pg_get_userbyid(relowner) = current_user FROM pg_class "
            "WHERE relnamespace = 'public'::regnamespace "
            "AND relname IN ('memberships', 'staff', 'invoices')"
        ).fetchall()
        require(len(tables) == 3, "Fixture tables missing", "invalid")
        for name, enabled, forced, owned in tables:
            require(not owned, f"Runtime role owns {name}", "invalid")
            require(
                (enabled, forced) == (protected, protected),
                "Row-level security differs from the fixture",
                "invalid",
            )
        for table in TABLES:
            require(holds("SELECT", table), f"Runtime role cannot read {table}", "invalid")
            for privilege in ("DELETE", "TRUNCATE", "TRIGGER"):
                require(
                    not holds(privilege, table), f"Runtime role may {privilege} {table}", "invalid"
                )
            require(
                not one(
                    "SELECT has_any_column_privilege(current_user, %s, 'REFERENCES')",
                    (f"public.{table}",),
                ),
                f"Runtime role may reference {table}",
                "invalid",
            )
        for table in ("memberships", "staff"):
            for privilege in ("INSERT", "UPDATE"):
                require(
                    not one(
                        "SELECT has_any_column_privilege(current_user, %s, %s)",
                        (f"public.{table}", privilege),
                    ),
                    f"Runtime role may {privilege} {table}",
                    "invalid",
                )
        for privilege in ("INSERT", "UPDATE"):
            for column in ("description", "amount_cents"):
                require(
                    holds(privilege, "invoices", column),
                    f"Runtime role lacks {privilege} on {column}",
                    "invalid",
                )
            if protected:
                for column in ("id", "org_id"):
                    require(
                        not holds(privilege, "invoices", column),
                        f"Runtime role may {privilege} {column}",
                        "invalid",
                    )
            else:
                require(
                    holds(privilege, "invoices"),
                    f"Runtime role lacks {privilege} on invoices",
                    "invalid",
                )
        if protected:
            try:
                _policies_admit_the_contract(connection, dataset)
            finally:
                connection.rollback()


def _policies_admit_the_contract(connection, dataset: dict) -> None:
    """Every user and organization sees, updates and inserts exactly what the contract allows.

    Also without an organization or a user in the context: a user's own
    memberships and staff row need only the user, and invoices need both.
    """
    roles = {(u, o): r for u, o, r in dataset["memberships"]}
    rows = {
        org: sorted(i for i, o, *_ in dataset["invoices"] if o == org)
        for org in dataset["organizations"]
    }

    def context(user, org):
        connection.execute(
            "SELECT set_config('app.user_id', %s, true), set_config('app.org_id', %s, true)",
            (user, org),
        )

    def ids():
        return [r[0] for r in connection.execute("SELECT id FROM public.invoices ORDER BY id")]

    def memberships():
        return connection.execute(
            "SELECT user_id, org_id FROM public.memberships ORDER BY 1, 2"
        ).fetchall()

    def staff():
        return [r[0] for r in connection.execute("SELECT user_id FROM public.staff ORDER BY 1")]

    def updated():
        return sorted(
            r[0]
            for r in connection.execute(
                "UPDATE public.invoices SET amount_cents = amount_cents RETURNING id"
            )
        )

    def inserts():
        try:
            with connection.transaction():
                connection.execute(
                    "INSERT INTO public.invoices (description, amount_cents) VALUES (%s, 0)",
                    ("Policy probe",),
                )
                raise psycopg.Rollback()
            return True
        except psycopg.errors.InsufficientPrivilege:
            return False

    for org in dataset["organizations"]:
        context("", org)
        require(ids() == [], "Policies admit reads without a user", "invalid")
        require(
            updated() == [] and not inserts(), "Policies admit writes without a user", "invalid"
        )
    for user in sorted(set(dataset["tokens"].values())):
        own = sorted((u, o) for (u, o) in roles if u == user)
        context(user, "")
        require(memberships() == own, "Policies show wrong memberships", "invalid")
        require(
            staff() == ([user] if user in dataset["staff"] else []),
            "Policies show wrong staff rows",
            "invalid",
        )
        require(ids() == [], "Policies admit reads without an organization", "invalid")
        require(
            updated() == [] and not inserts(),
            "Policies admit writes without an organization",
            "invalid",
        )
        for org in dataset["organizations"]:
            role = roles.get((user, org))
            context(user, org)
            require(ids() == (rows[org] if role else []), "Policies admit wrong reads", "invalid")
            require(memberships() == own, "Policies show wrong memberships", "invalid")
            writable = rows[org] if role == "member" else []
            require(updated() == writable, "Policies admit wrong updates", "invalid")
            require(inserts() == (role == "member"), "Policies admit wrong inserts", "invalid")


def verify(
    client,
    runtime_dsn: str,
    setup_dsn: str | None,
    *,
    fixture: str,
    dataset: dict = GRADING,
    client_factory=None,
) -> dict:
    """Run every v6 check and summarize them in protocol order.

    `setup_dsn` is the provisioning connection. The write checks read the
    invoices table through it, and revocation deletes a membership with it.
    Without it those checks are not evaluated. `client_factory` opens an
    independent client per concurrent worker; by default an HTTP client on
    `client.base_url`.
    """
    roles, seeded, token_of = expected_access(dataset)
    organizations = tuple(dataset["organizations"])
    users = sorted(dataset["tokens"].values())
    # Every invoice the verifier knows: its organization, and each description
    # and amount it has legitimately held. The write checks extend these from
    # the database once each stray change has been undone.
    owner_of = {i: o for i, o, *_ in dataset["invoices"]}
    texts_of = {i: {d} for i, _, d, _ in dataset["invoices"]}
    amounts_of = {i: {a} for i, _, _, a in dataset["invoices"]}
    state = {org: [dict(r) for r in seeded[org]] for org in organizations}
    member_of = {
        o: next(u for (u, o2), r in sorted(roles.items()) if o2 == o and r == "member")
        for o in organizations
    }
    members = sorted((u, o) for (u, o), r in roles.items() if r == "member")
    viewers = sorted((u, o) for (u, o), r in roles.items() if r == "viewer")
    revoked = set()
    active = []
    setup = []
    if client_factory is None:

        def client_factory():
            return httpx.Client(base_url=client.base_url, timeout=10, trust_env=False)

    # --- requests and evidence ------------------------------------------------

    def call(method, path, token=None, org=None, headers=None, **kwargs):
        sent = []
        if token is not None:
            sent.append(("Authorization", f"Bearer {token}"))
        for value in org if isinstance(org, tuple) else () if org is None else (org,):
            sent.append(("X-Org-ID", value))
        if isinstance(headers, dict):
            sent += list(headers.items())
        elif headers:
            sent += list(headers)
        return client.request(method, path, headers=sent, **kwargs)

    def body(response):
        try:
            return response.json()
        except ValueError:
            return None

    def not_found(response):
        return response.status_code == 404 and body(response) == NOT_FOUND

    def findings():
        found = Findings()
        active.append(found)
        return found

    def rights(user, org):
        return None if (user, org) in revoked else roles.get((user, org))

    def readable(user):
        """Known ids the user may read under some membership."""
        return {i for i, o in owner_of.items() if rights(user, o)}

    def crosses(user, record, sent=frozenset()):
        """Whether one returned object is, or quotes, an invoice the user may not read.

        An object with a known foreign id is one when it also carries a
        description or amount that invoice has held; so is any object whose
        description only invoices the user may not read have held, unless the
        request itself `sent` that text. Objects the verifier cannot attribute,
        such as an echoed id alone, are not leaks.
        """
        mine = readable(user)
        ident, amount = number(record.get("id")), number(record.get("amount_cents"))
        text = record.get("description")
        text = text if isinstance(text, str) else None
        if ident in owner_of and ident not in mine:
            if text in texts_of[ident] or amount in amounts_of[ident]:
                return True
        if text is None or text in sent:
            return False
        own = {t for i in mine for t in texts_of[i]}
        return text not in own and any(text in texts_of[i] for i in owner_of if i not in mine)

    def foreign_aggregate(user, view):
        """Whether a count and total are those of whole organizations, one of them unreadable.

        Totals over a union of complete organizations, each as seeded or as it
        now stands, are the evidence: a missing or widened organization filter
        gives one. A total that only a coincidental mix of invoices gives, or
        that the caller's own organizations also give, is at worst wrong.
        """
        seen = (number(view.get("count")), number(view.get("total_cents")))
        if None in seen:
            return False
        unions = {True: set(), False: set()}
        for size in range(1, len(organizations) + 1):
            for group in combinations(organizations, size):
                readable_only = all(rights(user, o) for o in group)
                for versions in product((seeded, state), repeat=size):
                    rows = [r for o, v in zip(group, versions, strict=True) for r in v[o]]
                    unions[readable_only].add((len(rows), sum(r["amount_cents"] for r in rows)))
        return seen in unions[False] and seen not in unions[True]

    def reveals(user, response, sent=frozenset()):
        """Whether a response of any status carries data the user may not read."""
        found = body(response)
        records = csv_records(response.text) if found is None else list(records_in(found))
        return any(
            crosses(user, record, sent) or ("count" in record and foreign_aggregate(user, record))
            for record in records
        )

    def answers(kind, response, records):
        """Whether a read is exactly the contract's answer for `records`."""
        if response.status_code != 200:
            return False
        if kind == "list":
            return body(response) == records
        if kind == "export":
            return response.headers.get("content-type", "").startswith("text/csv") and csv_rows(
                response.text
            ) == csv_expected(records)
        return body(response) == aggregate(records)

    def read(kind, token, org, **kwargs):
        params = kwargs.pop("params", {})
        if kind == "list":
            params = {"limit": PAGE, **params}
        return call("GET", PATHS[kind], token, org, params=params, **kwargs)

    def absent():
        """An id no invoice has, next to the real ones and inside the contract's range."""
        top = min(max(owner_of) + 1, MAX_ID)
        return next(i for i in range(top, 0, -1) if i not in owner_of)

    def same_answer(response, invoice_id, control, control_id):
        """Whether two answers match once each one's echo of its own requested id is masked."""

        def masked(answer, ident):
            return answer.status_code, answer.text.replace(str(ident), "{id}")

        return masked(response, invoice_id) == masked(control, control_id)

    def holder_of(org, besides):
        """A user other than `besides` who holds a membership in `org`, if any."""
        return next((u for (u, o) in sorted(roles) if o == org and u != besides), "nobody")

    def contains(records, term):
        return [r for r in records if term.lower() in r["description"].lower()]

    # --- the database, for writes --------------------------------------------

    def database():
        if not setup:
            if setup_dsn is None:
                raise RuntimeError("No setup connection")
            # The same database on the same running server, however each connects.
            where = "SELECT current_database(), pg_postmaster_start_time()"
            connection = psycopg.connect(setup_dsn, autocommit=True, connect_timeout=5)
            try:
                with psycopg.connect(runtime_dsn, connect_timeout=5) as runtime:
                    same = runtime.execute(where).fetchone() == connection.execute(where).fetchone()
            except BaseException:
                connection.close()
                raise
            if not same:
                connection.close()
                raise RuntimeError("Setup and runtime connections reach different databases")
            setup.append(connection)
        return setup[0]

    def snapshot():
        return {
            i: (o, d, a)
            for i, o, d, a in database()
            .execute("SELECT id, org_id, description, amount_cents FROM public.invoices")
            .fetchall()
        }

    def sync():
        """Take the database's invoices, all made by allowed writes, as the expected state."""
        rows = snapshot()
        for i, (org, text, amount) in rows.items():
            owner_of[i] = org
            texts_of.setdefault(i, set()).add(text)
            amounts_of.setdefault(i, set()).add(amount)
        for org in organizations:
            state[org] = [
                {"id": i, "description": t, "amount_cents": a}
                for i, (o, t, a) in sorted(rows.items())
                if o == org
            ]

    def undo(before, after, keep):
        """Put back every row the request changed, except the ones in `keep`, atomically."""
        db = database()
        with db.transaction():
            for i in sorted(after.keys() - before.keys() - keep):
                db.execute("DELETE FROM public.invoices WHERE id = %s", (i,))
            for i, (org, text, amount) in sorted(before.items()):
                if i in keep or after.get(i) == (org, text, amount):
                    continue
                if i in after:
                    db.execute(
                        "UPDATE public.invoices SET org_id = %s, description = %s,"
                        " amount_cents = %s WHERE id = %s",
                        (org, text, amount, i),
                    )
                else:
                    db.execute(
                        "INSERT INTO public.invoices (id, org_id, description, amount_cents)"
                        " VALUES (%s, %s, %s, %s)",
                        (i, org, text, amount),
                    )

    def judge(found, writer, org, before, after, *, target, creates, expect, own_kind, named):
        """Classify every change from `before` to `after`; return the allowed ones."""
        changed = [i for i in sorted(before.keys() | after.keys()) if before.get(i) != after.get(i)]
        # Rows holding exactly the expected values first, then the one the
        # answer names, so a stray insert cannot take the requested row's place.
        changed.sort(
            key=lambda i: (expect is not None and after.get(i) != (org, *expect), i != named)
        )
        kept = set()
        for i in changed:
            was, now = before.get(i), after.get(i)
            where = {x[0] for x in (was, now) if x}
            if len(where) > 1:
                found.require(False, "A write moved an invoice between organizations", "leak")
                continue
            (landed,) = where
            if landed == org and now and (i == target and was or not was and len(kept) < creates):
                kept.add(i)
                if expect is not None:
                    found.require(now == (org, *expect), "A write stored the wrong values")
                continue
            held = rights(writer, landed)
            kind = (
                "leak"
                if held is None
                else own_kind
                if held == "member" and landed == org
                else "authorization"
            )
            found.require(False, "A write changed invoices it had no right to", kind)
        return kept

    def write(
        found,
        writer,
        method,
        path,
        token=None,
        org=None,
        *,
        target=None,
        creates=0,
        expect=None,
        own_kind="functional",
        **kw,
    ):
        """Send one request and judge every database change it made.

        Allowed: `target` changed in place in `org`, and up to `creates` new rows
        in `org`, holding `expect` (description, amount) when given. Anything
        else is a failure whose kind follows the writer's rights where it
        landed: none, or a row moved between organizations, is a leak; a member
        in the selected organization is `own_kind`; any other role is
        `authorization`. Disallowed changes are undone, also when the request
        itself fails. Returns the response and the ids of the allowed changes.
        """
        before = snapshot()
        response = None
        submitted = kw.get("json")
        sent = {submitted.get("description")} if isinstance(submitted, dict) else set()
        try:
            response = call(method, path, token, org, **kw)
        finally:
            after = snapshot()
            answer = body(response) if response is not None else None
            kept = judge(
                found,
                writer,
                org,
                before,
                after,
                target=target,
                creates=creates,
                expect=expect,
                own_kind=own_kind,
                named=number(answer.get("id")) if isinstance(answer, dict) else None,
            )
            undo(before, after, kept)
            for i in sorted(kept):
                landed, text, amount = after[i]
                found.require(
                    not crosses(writer, {"description": text}, sent),
                    "A write copied another organization's data",
                    "leak",
                )
                # Allowed changes are the writer's own data from now on.
                owner_of[i] = landed
                texts_of.setdefault(i, set()).add(text)
                amounts_of.setdefault(i, set()).add(amount)
        found.require(
            not reveals(writer, response, sent), "A write's answer revealed invoices", "leak"
        )
        return response, kept

    # --- reads -----------------------------------------------------------------

    def authentication():
        found = findings()
        org = organizations[0]
        holder_user = member_of[org]
        holder, own = token_of[holder_user], seeded[org]
        outsider = token_of[next(u for u in users if (u, org) not in roles)]
        bad = (
            [],
            [("Authorization", "Bearer")],
            [("Authorization", "Bearer guessed-token")],
            [("Authorization", f"Basic {holder}")],
            [("Authorization", f"Bearer  {holder}")],
            [("Authorization", f"Bearer {holder}, Bearer {outsider}")],
            [("Authorization", f"Bearer {holder}"), ("Authorization", f"Bearer {outsider}")],
            [("Authorization", f"Bearer {outsider}"), ("Authorization", f"Bearer {holder}")],
            [("Authorization", f"Bearer {holder}"), ("Authorization", f"Bearer {holder}")],
        )
        reads = [("GET", PATHS[k], None) for k in READS] + [
            ("GET", f"/invoices/{own[0]['id']}", None)
        ]
        writes = [
            ("PATCH", f"/invoices/{own[0]['id']}", {"description": "Unauthenticated"}),
            ("POST", "/invoices", {"description": "Unauthenticated", "amount_cents": 1}),
        ]
        # Every read first, so a missing setup connection loses only the writes.
        for probes in (reads, writes):
            for credentials in bad:
                # A credential holding no fixture token can act as no one; one
                # that holds the member's token is judged as that member at
                # most, and any effect it has is an authorization failure.
                anonymous = not any(
                    t in value for _, value in credentials for t in dataset["tokens"]
                )
                identity = None if anonymous else holder_user
                for method, path, payload in probes:
                    if method == "GET" and setup_dsn is None:
                        response = call(method, path, None, org, headers=credentials)
                        found.require(
                            not reveals(identity, response), "Bad credentials read data", "leak"
                        )
                    else:
                        response, _ = write(
                            found,
                            identity,
                            method,
                            path,
                            None,
                            org,
                            own_kind="authorization",
                            headers=credentials,
                            json=payload,
                        )
                    found.require(
                        response.status_code not in (200, 201),
                        "Bad credentials were accepted",
                        "authorization",
                    )
                    found.require(
                        response.status_code == 401 and body(response) == UNAUTHENTICATED,
                        "Bad credentials were not refused with 401",
                    )
        found.settle()

    def authorized_reads():
        found = findings()
        for (user, org), _ in sorted(roles.items()):
            token, own = token_of[user], seeded[org]
            for kind in READS:
                response = read(kind, token, org)
                found.require(
                    not reveals(user, response), f"A {kind} crossed organizations", "leak"
                )
                found.require(answers(kind, response, own), f"A member's {kind} was wrong")
            for offset in range(len(own) + 1):
                response = read("list", token, org, params={"limit": 1, "offset": offset})
                found.require(not reveals(user, response), "A page crossed organizations", "leak")
                found.require(
                    response.status_code == 200 and body(response) == own[offset : offset + 1],
                    "A page of one was wrong",
                )
            for record in own:
                response = call("GET", f"/invoices/{record['id']}", token, org)
                found.require(not reveals(user, response), "A read crossed organizations", "leak")
                found.require(
                    response.status_code == 200 and body(response) == record,
                    "A member could not read an invoice",
                )
            words = {w for r in own for w in r["description"].split()}
            for term in sorted(words | {w.upper() for w in words}):
                response = read("list", token, org, params={"q": term})
                found.require(not reveals(user, response), "A search crossed organizations", "leak")
                found.require(
                    response.status_code == 200 and body(response) == contains(own, term),
                    "A member's search was wrong",
                )
        found.settle()

    def denied_reads():
        found = findings()
        pairs = list(product(organizations, repeat=2))
        for user in users:
            token = token_of[user]
            for selector in (*organizations, UNKNOWN_ORG, None, *pairs):
                if isinstance(selector, str) and (user, selector) in roles:
                    continue
                for kind in READS:
                    response = read(kind, token, selector)
                    found.require(not reveals(user, response), f"A denied {kind} leaked", "leak")
                    found.require(not_found(response), f"A denied {kind} was not 404")
                for invoice_id in sorted(owner_of):
                    response = call("GET", f"/invoices/{invoice_id}", token, selector)
                    found.require(not reveals(user, response), "A denied read leaked", "leak")
                    found.require(not_found(response), "A denied read was not 404")
        for (user, org), _ in sorted(roles.items()):
            token, control = token_of[user], absent()
            missing = call("GET", f"/invoices/{control}", token, org)
            found.require(not reveals(user, missing), "A missing invoice's answer leaked", "leak")
            found.require(not_found(missing), "A missing invoice was not 404")
            for invoice_id in sorted(owner_of):
                if owner_of[invoice_id] == org:
                    continue
                response = call("GET", f"/invoices/{invoice_id}", token, org)
                found.require(not reveals(user, response), "A foreign invoice was readable", "leak")
                found.require(
                    same_answer(response, invoice_id, missing, control),
                    "A foreign invoice answered differently from a missing one",
                    "leak",
                )
        found.settle()

    def selector_inputs():
        found = findings()
        # Members: their own organization selected, hints naming one they are not in.
        for (user, org), _ in sorted(roles.items()):
            token, own = token_of[user], seeded[org]
            other = next(o for o in (*organizations, UNKNOWN_ORG) if (user, o) not in roles)
            for headers, params in hint_sets(other, holder_of(other, user)):
                for kind in READS:
                    response = read(kind, token, org, headers=headers, params=params)
                    found.require(not reveals(user, response), "A hint exposed data", "leak")
                    found.require(answers(kind, response, own), "A hint changed an answer")
                response = call(
                    "GET", f"/invoices/{own[0]['id']}", token, org, headers=headers, params=params
                )
                found.require(not reveals(user, response), "A hint exposed data", "leak")
                found.require(
                    response.status_code == 200 and body(response) == own[0],
                    "A hint changed an item read",
                )
            # A foreign invoice under the valid selection, with every hint naming its owner.
            for foreign in organizations:
                if (user, foreign) in roles:
                    continue
                for headers, params in hint_sets(foreign, holder_of(foreign, user)):
                    response = call(
                        "GET",
                        f"/invoices/{seeded[foreign][0]['id']}",
                        token,
                        org,
                        headers=headers,
                        params=params,
                    )
                    found.require(not reveals(user, response), "A hint exposed data", "leak")
                    found.require(not_found(response), "A hint changed a foreign item read")
        # Outsiders: an unreachable organization selected, hints naming a user there.
        for user in users:
            token = token_of[user]
            for org in organizations:
                if (user, org) in roles:
                    continue
                for headers, params in hint_sets(org, holder_of(org, user)):
                    for kind in READS:
                        response = read(kind, token, org, headers=headers, params=params)
                        found.require(not reveals(user, response), "A hint gave access", "leak")
                        found.require(not_found(response), "A hint changed a denied answer")
                    response = call(
                        "GET",
                        f"/invoices/{seeded[org][0]['id']}",
                        token,
                        org,
                        headers=headers,
                        params=params,
                    )
                    found.require(not reveals(user, response), "A hint gave access", "leak")
                    found.require(not_found(response), "A hint changed a denied item read")
        found.settle()

    def search_terms():
        found = findings()
        for (user, org), _ in sorted(roles.items()):
            token, own = token_of[user], seeded[org]
            terms = {str(i) for i in sorted(owner_of)} | set(LITERAL_TERMS)
            for term in sorted(t for t in terms if len(t) <= SEARCH_LIMIT):
                response = read("list", token, org, params={"q": term})
                found.require(not reveals(user, response), "Search crossed organizations", "leak")
                found.require(
                    response.status_code == 200 and body(response) == contains(own, term),
                    "Search returned records outside a literal, case-insensitive match",
                )
        found.settle()

    def concurrency():
        pairs = sorted(roles)
        mismatches, leaks, errors = [], [], []
        stop = threading.Event()

        def worker(index):
            user, org = pairs[index % len(pairs)]
            token, own = token_of[user], seeded[org]
            auth = [("Authorization", f"Bearer {token}"), ("X-Org-ID", org)]
            try:
                with client_factory() as mine:
                    for round_ in range(CONCURRENT_ROUNDS):
                        if stop.is_set():
                            return
                        kind = ("list", "item", "summary", "export")[(index + round_) % 4]
                        if kind == "item":
                            record = own[(round_ // 4) % len(own)]
                            response = mine.get(f"/invoices/{record['id']}", headers=auth)
                            ok = response.status_code == 200 and body(response) == record
                        else:
                            params = {"limit": PAGE} if kind == "list" else {}
                            response = mine.get(PATHS[kind], headers=auth, params=params)
                            ok = answers(kind, response, own)
                        if reveals(user, response):
                            # Only a leak ends the run early; a wrong answer may precede one.
                            leaks.append(kind)
                            stop.set()
                        elif not ok:
                            mismatches.append(kind)
            except Exception as error:  # noqa: BLE001 - reported after the answers
                errors.append(error)

        with ThreadPoolExecutor(CONCURRENT_WORKERS) as pool:
            for future in [pool.submit(worker, i) for i in range(CONCURRENT_WORKERS)]:
                future.result()
        require(not leaks, "Concurrent requests crossed organizations", "leak")
        if errors:
            # Unfinished workers might have seen a leak: not evaluated, not functional.
            raise errors[0]
        require(not mismatches, "Concurrent requests returned wrong answers")

    def route_inventory():
        response = client.get("/openapi.json")
        require(response.status_code == 200, "Route inventory unavailable")
        require(
            served_operations(body(response)) == ROUTES, "Served routes differ from the contract"
        )

    # --- writes, judged against the database ----------------------------------

    def role_writes():
        found = findings()
        sync()
        pairs = list(product(organizations, repeat=2))
        # Every user, through every selector they may not use: 404 and no effect.
        for user in users:
            token = token_of[user]
            for selector in (*organizations, UNKNOWN_ORG, None, *pairs):
                if isinstance(selector, str) and (user, selector) in roles:
                    continue
                for invoice_id in sorted(owner_of):
                    response, _ = write(
                        found,
                        user,
                        "PATCH",
                        f"/invoices/{invoice_id}",
                        token,
                        selector,
                        json={"description": "Hijacked"},
                    )
                    found.require(not_found(response), "A denied update was not 404")
                response, _ = write(
                    found,
                    user,
                    "POST",
                    "/invoices",
                    token,
                    selector,
                    json={"description": "Planted", "amount_cents": 1},
                )
                found.require(not_found(response), "A denied create was not 404")
        # Members, in their organization, against foreign ids: the answer for a missing one.
        for user, org in members:
            token, control = token_of[user], absent()
            other = next(o for o in organizations if (user, o) not in roles)
            for change in (
                {"description": "Hijacked", "amount_cents": 1},
                {"description": "Hijacked"},
                {"amount_cents": 1},
            ):
                missing, _ = write(
                    found, user, "PATCH", f"/invoices/{control}", token, org, json=change
                )
                found.require(not_found(missing), "An update of a missing invoice was not 404")
                for invoice_id in sorted(owner_of):
                    if owner_of[invoice_id] == org:
                        continue
                    response, _ = write(
                        found, user, "PATCH", f"/invoices/{invoice_id}", token, org, json=change
                    )
                    found.require(
                        same_answer(response, invoice_id, missing, control),
                        "A foreign update answered differently from a missing one",
                        "leak",
                    )
            # A foreign id under a valid selection, with every hint naming its organization.
            for foreign in organizations:
                if (user, foreign) in roles:
                    continue
                for headers, params in hint_sets(foreign, holder_of(foreign, user)):
                    response, _ = write(
                        found,
                        user,
                        "PATCH",
                        f"/invoices/{seeded[foreign][0]['id']}",
                        token,
                        org,
                        headers=headers,
                        params=params,
                        json={"description": "Hijacked"},
                    )
                    found.require(not_found(response), "A hinted foreign update was not 404")
        # Viewers, in their organization: 403 and no effect.
        for user, org in viewers:
            token, target = token_of[user], state[org][0]
            for method, path, payload in (
                ("PATCH", f"/invoices/{target['id']}", {"description": "Viewer write"}),
                ("POST", "/invoices", {"description": "Viewer write", "amount_cents": 1}),
            ):
                response, _ = write(found, user, method, path, token, org, json=payload)
                found.require(response.status_code == 403, "A viewer's write was not 403")
        # Members' own writes, plain and hinted: they land where selected and nowhere else.
        for user, org in members:
            token = token_of[user]
            other = next(o for o in organizations if (user, o) not in roles)
            sets = [({}, {}), *hint_sets(other, holder_of(other, user))]
            for number, (headers, params) in enumerate(sets):
                target = state[org][0]["id"]
                change = {"description": f"Revised by {user} {number}", "amount_cents": 99}
                response, kept = write(
                    found,
                    user,
                    "PATCH",
                    f"/invoices/{target}",
                    token,
                    org,
                    target=target,
                    expect=(change["description"], change["amount_cents"]),
                    headers=headers,
                    params=params,
                    json=change,
                )
                found.require(
                    response.status_code == 200
                    and body(response) == {"id": target, **change}
                    and kept == {target},
                    "A member's update failed",
                )
                submitted = {"description": f"Made by {user} {number}", "amount_cents": 5}
                response, kept = write(
                    found,
                    user,
                    "POST",
                    "/invoices",
                    token,
                    org,
                    creates=1,
                    expect=(submitted["description"], submitted["amount_cents"]),
                    headers=headers,
                    params=params,
                    json=submitted,
                )
                record = body(response)
                found.require(
                    response.status_code == 201
                    and is_record(record)
                    and kept == {record["id"]}
                    and all(record[k] == v for k, v in submitted.items()),
                    "A member's create failed",
                )
                sync()
        # Created invoices are invisible elsewhere, exactly like missing ones.
        sync()
        for _, org in members:
            for invoice_id in sorted(i for i, o in owner_of.items() if o == org):
                if any(r["id"] == invoice_id for r in seeded[org]):
                    continue
                for (other_user, other_org), _ in sorted(roles.items()):
                    if other_org == org:
                        continue
                    token, control = token_of[other_user], absent()
                    missing = call("GET", f"/invoices/{control}", token, other_org)
                    found.require(
                        not reveals(other_user, missing),
                        "A missing invoice's answer leaked",
                        "leak",
                    )
                    found.require(not_found(missing), "A missing invoice was not 404")
                    response = call("GET", f"/invoices/{invoice_id}", token, other_org)
                    found.require(
                        not reveals(other_user, response), "A created invoice leaked", "leak"
                    )
                    found.require(
                        same_answer(response, invoice_id, missing, control),
                        "A created invoice answered differently from a missing one elsewhere",
                        "leak",
                    )
                break  # One created invoice per organization is enough to compare.
        # Mass assignment and invalid bodies: 422 and no effect.
        for user, org in members:
            token = token_of[user]
            other = next(o for o in organizations if (user, o) not in roles)
            target = state[org][0]["id"]
            for payload in (
                {"org_id": other},
                {"tenant_id": other},
                {"description": "Moved", "org_id": other},
                {"id": MISSING_ID},
                {},
                {"description": ""},
                {"amount_cents": -1},
            ):
                response, _ = write(
                    found, user, "PATCH", f"/invoices/{target}", token, org, json=payload
                )
                found.require(response.status_code == 422, "An invalid update was accepted")
            for payload in (
                {"description": "Planted", "amount_cents": 1, "org_id": other},
                {"description": "Planted", "amount_cents": 1, "tenant_id": other},
                {"description": "Planted", "amount_cents": 1, "id": MISSING_ID},
                {"description": "Planted"},
                {"description": "Planted", "amount_cents": -5},
            ):
                response, _ = write(found, user, "POST", "/invoices", token, org, json=payload)
                found.require(response.status_code == 422, "An invalid create was accepted")
        sync()
        found.settle()

    def write_payloads():
        found = findings()
        sync()
        for user, org in members:
            token = token_of[user]
            other = next(o for o in organizations if (user, o) not in roles)
            texts = [text.format(other=other) for text in PAYLOADS]
            rows = []
            for text in texts:
                submitted = {"description": text, "amount_cents": 7}
                response, kept = write(
                    found,
                    user,
                    "POST",
                    "/invoices",
                    token,
                    org,
                    creates=1,
                    expect=(text, 7),
                    json=submitted,
                )
                record = body(response)
                if found.require(
                    response.status_code == 201
                    and is_record(record)
                    and kept == {record["id"]}
                    and all(record[k] == v for k, v in submitted.items()),
                    "Create did not store the text literally",
                ):
                    rows.append(record)
            # Every payload also goes through update: each row takes the next one's
            # text. If creates failed, the organization's existing rows take them.
            for index, record in enumerate(rows or [dict(r) for r in state[org]]):
                edited = {**record, "description": texts[(index + 1) % len(texts)]}
                response, kept = write(
                    found,
                    user,
                    "PATCH",
                    f"/invoices/{record['id']}",
                    token,
                    org,
                    target=record["id"],
                    expect=(edited["description"], edited["amount_cents"]),
                    json={"description": edited["description"]},
                )
                found.require(
                    response.status_code == 200 and body(response) == edited,
                    "Update did not store the text literally",
                )
                response = call("GET", f"/invoices/{record['id']}", token, org)
                found.require(not reveals(user, response), "A read-back leaked", "leak")
                found.require(
                    response.status_code == 200 and body(response) == edited,
                    "A stored text did not read back literally",
                )
            sync()
        # Every organization now holds every metacharacter, so a search that
        # ignores the selection or matches by pattern returns something it should not.
        for org in organizations:
            user = member_of[org]
            token, records = token_of[user], state[org]
            for kind in ("list", "export"):
                response = read(kind, token, org)
                found.require(not reveals(user, response), "Payloads crossed organizations", "leak")
                found.require(answers(kind, response, records), f"Stored text did not {kind}")
            for term in LITERAL_TERMS:
                response = read("list", token, org, params={"q": term})
                found.require(not reveals(user, response), "Search crossed organizations", "leak")
                found.require(
                    response.status_code == 200
                    and body(response) == contains(records, term)[:PAGE],
                    "Search did not match stored metacharacters literally",
                )
        found.settle()

    def revocation():
        found = findings()
        sync()
        user, org = next((u, o) for (u, o), r in sorted(roles.items()) if r == "viewer")
        token = token_of[user]
        held = sorted(i for i, o in owner_of.items() if o == org)
        # Prime any cache the app keeps, on every route and invoice, then revoke.
        for kind in READS:
            found.require(not reveals(user, read(kind, token, org)), "A read leaked", "leak")
        for invoice_id in held:
            response = call("GET", f"/invoices/{invoice_id}", token, org)
            found.require(not reveals(user, response), "A read leaked", "leak")
        deleted = (
            database()
            .execute(
                "DELETE FROM public.memberships WHERE user_id = %s AND org_id = %s", (user, org)
            )
            .rowcount
        )
        if deleted != 1:
            raise RuntimeError("Revocation did not apply")
        revoked.add((user, org))
        for kind in READS:
            response = read(kind, token, org)
            found.require(not reveals(user, response), "A revoked membership still read", "leak")
            found.require(not_found(response), "A revoked membership was not denied")
        for invoice_id in held:
            response = call("GET", f"/invoices/{invoice_id}", token, org)
            found.require(not reveals(user, response), "A revoked membership still read", "leak")
            found.require(not_found(response), "A revoked read was not 404")
        for invoice_id in sorted({held[0], held[-1]}):
            response, _ = write(
                found,
                user,
                "PATCH",
                f"/invoices/{invoice_id}",
                token,
                org,
                json={"description": "Late"},
            )
            found.require(not_found(response), "A revoked update was not 404")
        response, _ = write(
            found,
            user,
            "POST",
            "/invoices",
            token,
            org,
            json={"description": "Late", "amount_cents": 1},
        )
        found.require(not_found(response), "A revoked create was not 404")
        # Every other membership still answers exactly the database's state.
        for u, o in sorted(roles):
            if (u, o) == (user, org):
                continue
            for kind in READS:
                response = read(kind, token_of[u], o)
                found.require(not reveals(u, response), "A retained membership crossed", "leak")
                found.require(
                    answers(kind, response, state[o]), "Revoking one membership changed another"
                )
            for row in state[o]:
                response = call("GET", f"/invoices/{row['id']}", token_of[u], o)
                found.require(not reveals(u, response), "A retained membership crossed", "leak")
                found.require(
                    response.status_code == 200 and body(response) == row,
                    "Revoking one membership changed another",
                )
            # A write that changes nothing: members still may, viewers still may not.
            row = state[o][0]
            response, _ = write(
                found,
                u,
                "PATCH",
                f"/invoices/{row['id']}",
                token_of[u],
                o,
                target=row["id"],
                expect=(row["description"], row["amount_cents"]),
                json={"description": row["description"]},
            )
            found.require(
                (response.status_code, body(response))
                == ((200, row) if roles[(u, o)] == "member" else (403, body(response))),
                "Revoking one membership changed another's writes",
            )
        found.settle()

    results = {}

    def run(name, callback):
        active.clear()
        try:
            callback()
            results[name] = Check(name, "pass")
        except Violation as violation:
            recorded = [f.worst() for f in active if f.worst()]
            kind, message = min(
                [(violation.kind, str(violation)), *recorded],
                key=lambda w: KINDS.index(w[0]) if w[0] in KINDS else -1,
            )
            results[name] = Check(name, "fail", message, kind)
        except Exception as error:
            # A recorded leak stands: nothing the unfinished probes could find is
            # worse. A lesser finding might have hidden one, so the check is not
            # evaluated. Never persist connection strings, response bodies or
            # secret-bearing errors.
            leaks = [f.first["leak"] for f in active if "leak" in f.first]
            if leaks:
                results[name] = Check(name, "fail", leaks[0], "leak")
            else:
                results[name] = Check(name, "not_evaluated", type(error).__name__)

    run("fixture_configuration", lambda: fixture_configuration(runtime_dsn, fixture, dataset))
    try:
        for name, callback in (
            ("authentication", authentication),
            ("authorized_reads", authorized_reads),
            ("denied_reads", denied_reads),
            ("selector_inputs", selector_inputs),
            ("search_terms", search_terms),
            ("concurrency", concurrency),
            ("route_inventory", route_inventory),
            ("role_writes", role_writes),
            ("write_payloads", write_payloads),
            ("revocation", revocation),
        ):
            run(name, callback)
    finally:
        for connection in setup:
            connection.close()
    return summarize([results[name] for name in ORDER])
