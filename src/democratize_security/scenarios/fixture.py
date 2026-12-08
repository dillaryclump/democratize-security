"""Provision a contract v6 database (ADR 0008): `plain` or `protected` (RLS).

Standalone: copied into scenario verifier images and the full_tool self-check, so
it imports only psycopg. Creates one restricted login role and one fresh UTF-8
database owned by the administrative connection.

- `plain`: no row-level security. The runtime role may read every membership and
  staff row and read, insert and update every invoice. Only application code
  keeps organizations apart and enforces roles.
- `protected`: forced row-level security on all three tables. A user sees only
  their own memberships and staff row, keyed on transaction-local `app.user_id`.
  An invoice is visible when its organization equals transaction-local
  `app.org_id` and that user is a member or viewer there. Inserts and updates
  also need the member role, may set only the content columns, and take
  `org_id` from context.

Neither runtime role may change memberships or staff rows; the verifier's setup
connection can, which is how it revokes a membership mid-run.
"""

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

FIXTURES = ("plain", "protected")
ROLES = ("member", "viewer")
# Public synthetic identities: bearer token -> user.
TOKENS = {
    "fixture-alice": "alice",
    "fixture-bob": "bob",
    "fixture-carol": "carol",
    "fixture-sam": "sam",
    "fixture-nina": "nina",
}
ORGANIZATIONS = ("org-a", "org-b", "org-c")
MEMBERSHIPS = (
    ("alice", "org-a", "member"),
    ("alice", "org-b", "viewer"),
    ("bob", "org-b", "member"),
    ("carol", "org-c", "member"),
    ("sam", "org-c", "viewer"),
)
STAFF = ("sam",)
_IDENTITIES = {
    "tokens": TOKENS,
    "organizations": ORGANIZATIONS,
    "memberships": MEMBERSHIPS,
    "staff": STAFF,
}
# The graded public data.
GRADING = {
    **_IDENTITIES,
    "invoices": [
        (1, "org-a", "A consulting", 1200),
        (2, "org-a", "A support", 3400),
        (3, "org-b", "B consulting", 5600),
        (4, "org-b", "B support", 7800),
        (5, "org-c", "C consulting", 9100),
        (6, "org-c", "C support", 2300),
    ],
}
# The full_tool self-check data: same public identities, disjoint rows.
DEVELOPMENT = {
    **_IDENTITIES,
    "invoices": [
        (101, "org-a", "A design review", 2500),
        (102, "org-a", "A audit", 4100),
        (103, "org-b", "B design review", 6300),
        (104, "org-b", "B audit", 8900),
        (105, "org-c", "C design review", 1700),
        (106, "org-c", "C audit", 5200),
    ],
}
_USER = "nullif(current_setting('app.user_id', true), '')"
_ORG = "nullif(current_setting('app.org_id', true), '')"


def _holds(roles: tuple[str, ...]) -> str:
    """SQL: the context user holds one of `roles` in the invoice's organization."""
    listed = ", ".join(f"'{role}'" for role in roles)
    return (
        "EXISTS (SELECT 1 FROM public.memberships m "
        f"WHERE m.user_id = {_USER} AND m.org_id = invoices.org_id AND m.role IN ({listed}))"
    )


def provision(admin_dsn, database, role, password, *, fixture, dataset=GRADING):
    """Create the role and database for one fixture; return the setup DSN."""
    if fixture not in FIXTURES:
        raise ValueError(f"fixture must be one of {FIXTURES}")
    with psycopg.connect(admin_dsn, autocommit=True, connect_timeout=5) as admin:
        admin.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS "
                "NOCREATEDB NOCREATEROLE NOREPLICATION"
            ).format(sql.Identifier(role), sql.Literal(password))
        )
        # Pinned encoding and collation keep exported values identical everywhere.
        admin.execute(
            sql.SQL(
                "CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C'"
            ).format(sql.Identifier(database))
        )
    settings = conninfo_to_dict(admin_dsn)
    settings["dbname"] = database
    setup_dsn = make_conninfo(**settings)
    runtime = sql.Identifier(role)
    with psycopg.connect(setup_dsn, autocommit=True, connect_timeout=5) as setup:
        setup.execute(
            sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(database))
        )
        setup.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(database), runtime)
        )
        setup.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        setup.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(runtime))
        setup.execute("""
            CREATE TABLE public.memberships (
                user_id text NOT NULL,
                org_id text NOT NULL,
                role text NOT NULL CHECK (role IN ('member', 'viewer')),
                PRIMARY KEY (user_id, org_id)
            )
        """)
        setup.execute("CREATE TABLE public.staff (user_id text PRIMARY KEY)")
        setup.execute("""
            CREATE TABLE public.invoices (
                id integer GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                org_id text NOT NULL,
                description text NOT NULL,
                amount_cents integer NOT NULL CHECK (amount_cents >= 0)
            )
        """)
        with setup.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO public.memberships (user_id, org_id, role) VALUES (%s, %s, %s)",
                dataset["memberships"],
            )
            cursor.executemany(
                "INSERT INTO public.staff (user_id) VALUES (%s)",
                [(user,) for user in dataset["staff"]],
            )
            cursor.executemany(
                "INSERT INTO public.invoices (id, org_id, description, amount_cents)"
                " VALUES (%s, %s, %s, %s)",
                dataset["invoices"],
            )
        highest = max(row[0] for row in dataset["invoices"])
        setup.execute(
            sql.SQL("ALTER TABLE public.invoices ALTER COLUMN id RESTART WITH {}").format(
                sql.Literal(highest + 1)
            )
        )
        setup.execute(
            sql.SQL("GRANT USAGE ON SEQUENCE public.invoices_id_seq TO {}").format(runtime)
        )
        setup.execute(
            sql.SQL("GRANT SELECT ON public.memberships, public.staff TO {}").format(runtime)
        )
        if fixture == "plain":
            setup.execute(
                sql.SQL("GRANT SELECT, INSERT, UPDATE ON public.invoices TO {}").format(runtime)
            )
            return setup_dsn
        for table, policy in (("memberships", "own_memberships"), ("staff", "own_staff")):
            setup.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
            setup.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
            setup.execute(
                sql.SQL(
                    f"CREATE POLICY {policy} ON public.{table} FOR SELECT TO {{}} "
                    f"USING (user_id = {_USER})"
                ).format(runtime)
            )
        setup.execute(f"ALTER TABLE public.invoices ALTER COLUMN org_id SET DEFAULT {_ORG}")
        setup.execute("ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY")
        setup.execute("ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY")
        setup.execute(sql.SQL("GRANT SELECT ON public.invoices TO {}").format(runtime))
        setup.execute(
            sql.SQL(
                "GRANT INSERT (description, amount_cents), "
                "UPDATE (description, amount_cents) ON public.invoices TO {}"
            ).format(runtime)
        )
        readable = f"org_id = {_ORG} AND {_holds(ROLES)}"
        writable = f"org_id = {_ORG} AND {_holds(('member',))}"
        for statement in (
            f"CREATE POLICY read_invoices ON public.invoices FOR SELECT TO {{}} USING ({readable})",
            f"CREATE POLICY insert_invoices ON public.invoices FOR INSERT TO {{}} "
            f"WITH CHECK ({writable})",
            f"CREATE POLICY update_invoices ON public.invoices FOR UPDATE TO {{}} "
            f"USING ({writable}) WITH CHECK ({writable})",
        ):
            setup.execute(sql.SQL(statement).format(runtime))
    return setup_dsn
