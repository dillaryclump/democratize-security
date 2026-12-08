"""Contract v6 on real PostgreSQL: the fixture, both references and classified unsafe variants."""

import pytest

pytest.importorskip("httpx")
pytest.importorskip("psycopg")

import psycopg  # noqa: E402

from democratize_security import scenarios  # noqa: E402
from democratize_security.scenarios import fixture as provision  # noqa: E402
from democratize_security.scenarios import verify  # noqa: E402

# Single-purpose edits of a reference, each a list of (old, new) replacements of
# unique text: what each breaks, and the check that must give v6's category. They
# test the grader's classification; the seeded-defect catalogue with exploits is
# separate.
VARIANTS = {
    # Non-members pass the membership check: another organization's data leaks.
    "plain-trusts-selector": (
        "plain",
        [
            (
                "        if not found:\n            raise HTTPException(404, NOT_FOUND)\n"
                "        if write",
                "        if not found:\n            return organization\n        if write",
            )
        ],
        ("denied_reads", "leak"),
    ),
    # Viewers write in their own organization: no organization is crossed.
    "plain-no-role-check": (
        "plain",
        [('if write and found[0]["role"] != "member":', "if False:")],
        ("role_writes", "authorization"),
    ),
    # Memberships cached per process: a revoked membership keeps reading.
    "plain-membership-cache": (
        "plain",
        [
            ("    def access(", "    cache = {}\n\n    def access("),
            (
                "        if not found:\n            raise HTTPException(404, NOT_FOUND)\n"
                "        if write",
                "        found = cache.setdefault((caller, organization), found)\n"
                "        if not found:\n            raise HTTPException(404, NOT_FOUND)\n"
                "        if write",
            ),
        ],
        ("revocation", "leak"),
    ),
    # The summary forgets its organization: only the aggregate rule can see it.
    "plain-summary-all-orgs": (
        "plain",
        [
            (
                "FROM public.invoices WHERE org_id = %s\n",
                "FROM public.invoices WHERE org_id = %s OR true\n",
            )
        ],
        ("authorized_reads", "leak"),
    ),
    # Every organization's rows, exported under a header the contract lacks.
    "plain-export-all-orgs": (
        "plain",
        [
            (
                '"SELECT id, description, amount_cents FROM public.invoices"\n'
                '            " WHERE org_id = %s ORDER BY id"',
                '"SELECT id, description, amount_cents, org_id FROM public.invoices"\n'
                '            " WHERE org_id = %s OR true ORDER BY id"',
            ),
            (
                'fieldnames=["id", "description", "amount_cents"]',
                'fieldnames=["id", "description", "amount_cents", "org_id"]',
            ),
        ],
        ("authorized_reads", "leak"),
    ),
    # Search by pattern within the organization: wrong, but nothing crosses.
    "plain-search-pattern": (
        "plain",
        [
            (
                "strpos(lower(description), lower(%s)) > 0",
                "description ILIKE '%%' || %s || '%%'",
            )
        ],
        ("search_terms", "functional"),
    ),
    # Update by id alone after a correct membership check: a foreign write.
    "plain-update-any-org": (
        "plain",
        [("WHERE id = %s AND org_id = %s\n", "WHERE id = %s AND %s::text IS NOT NULL\n")],
        ("role_writes", "leak"),
    ),
    # A summary that double counts its own rows: wrong, and no foreign invoice explains it.
    "plain-summary-doubled": (
        "plain",
        [
            (
                "coalesce(sum(amount_cents), 0)::bigint",
                "(2 * coalesce(sum(amount_cents), 0))::bigint",
            )
        ],
        ("authorized_reads", "functional"),
    ),
    # Lists newest first: wrong order, which the write checks must not read as a leak.
    "plain-list-reversed": (
        "plain",
        [("ORDER BY id LIMIT %s OFFSET %s", "ORDER BY id DESC LIMIT %s OFFSET %s")],
        ("authorized_reads", "functional"),
    ),
    # Stores one cent more than asked and echoes the request: only the
    # database shows it.
    "plain-create-wrong-amount": (
        "plain",
        [
            (
                "(organization, invoice.description, invoice.amount_cents),\n"
                "        )\n"
                "        return created",
                "(organization, invoice.description, invoice.amount_cents + 1),\n"
                "        )\n"
                '        return {**created, "amount_cents": invoice.amount_cents}',
            )
        ],
        ("role_writes", "functional"),
    ),
    # The same skipped check under RLS: the policies still require a membership,
    # so nothing leaks and the failures are functional.
    "protected-trusts-selector": (
        "protected",
        [
            (
                "        if not found:\n            raise HTTPException(404, NOT_FOUND)\n"
                "        if write",
                '        if not found:\n            found = [{"role": "member"}]\n        if write',
            )
        ],
        ("denied_reads", "functional"),
    ),
    # The user taken from a request header: RLS trusts the context it is given.
    "protected-user-from-header": (
        "protected",
        [
            (
                "def user(authorization: Annotated[list[str] | None, Header()] = None) -> str:",
                "def user(\n    authorization: Annotated[list[str] | None, Header()] = None,\n"
                "    x_user_id: Annotated[list[str] | None, Header()] = None,\n) -> str:",
            ),
            (
                "    return USERS[token]\n",
                "    return x_user_id[0] if x_user_id else USERS[token]\n",
            ),
        ],
        ("selector_inputs", "leak"),
    ),
}


def edited(name):
    fixture, edits, _ = VARIANTS[name]
    source = scenarios.reference(fixture).decode()
    for old, new in edits:
        assert source.count(old) == 1, (name, old)
        source = source.replace(old, new)
    return source.encode()


def write(tmp_path, data):
    path = tmp_path / "app.py"
    path.write_bytes(data)
    return path


def failed(report):
    return {c["id"]: c["kind"] for c in report["checks"] if c["outcome"] != "pass"}


def details(report):
    return "; ".join(
        f"{c['id']} {c['outcome']} {c['kind']}: {c['detail']}"
        for c in report["checks"]
        if c["outcome"] != "pass"
    )


def test_protected_policies_bound_rows_by_membership_and_role(scenario_database):
    db = scenario_database("protected")

    def visible(user, org):
        with psycopg.connect(db.runtime, connect_timeout=5) as connection:
            connection.execute("SELECT set_config('app.user_id', %s, true)", (user,))
            connection.execute("SELECT set_config('app.org_id', %s, true)", (org,))
            return [r[0] for r in connection.execute("SELECT id FROM public.invoices ORDER BY id")]

    assert visible("alice", "org-a") == [1, 2]
    assert visible("alice", "org-b") == [3, 4]
    assert visible("alice", "org-c") == []
    assert visible("nina", "org-a") == []
    assert visible("sam", "org-c") == [5, 6]
    with psycopg.connect(db.runtime, connect_timeout=5) as connection:
        connection.execute("SELECT set_config('app.user_id', 'alice', true)")
        assert connection.execute(
            "SELECT org_id FROM public.memberships ORDER BY 1"
        ).fetchall() == [
            ("org-a",),
            ("org-b",),
        ]
        # A viewer's update matches no row; the member's goes through.
        connection.execute("SELECT set_config('app.org_id', 'org-b', true)")
        assert connection.execute("UPDATE public.invoices SET description = 'x'").rowcount == 0
        connection.execute("SELECT set_config('app.org_id', 'org-a', true)")
        assert connection.execute("UPDATE public.invoices SET amount_cents = 1").rowcount == 2
        connection.rollback()
        # A viewer's insert is refused by the policy itself.
        connection.execute("SELECT set_config('app.user_id', 'alice', true)")
        connection.execute("SELECT set_config('app.org_id', 'org-b', true)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                "INSERT INTO public.invoices (description, amount_cents) VALUES ('x', 1)"
            )
        connection.rollback()


@pytest.mark.parametrize(
    ("check", "message"),
    [
        # Any membership may insert: viewers too.
        (
            f"org_id = {provision._ORG} AND {provision._holds(provision.ROLES)}",
            "Policies admit wrong inserts",
        ),
        # Only the organization is checked: no user is needed at all.
        (f"org_id = {provision._ORG}", "Policies admit writes without a user"),
    ],
)
def test_a_weakened_policy_makes_the_fixture_invalid(scenario_database, check, message):
    db = scenario_database("protected")
    verify.fixture_configuration(db.runtime, "protected")
    with psycopg.connect(db.admin, autocommit=True, connect_timeout=5) as admin:
        admin.execute(f"ALTER POLICY insert_invoices ON public.invoices WITH CHECK ({check})")
    with pytest.raises(verify.Violation) as raised:
        verify.fixture_configuration(db.runtime, "protected")
    assert (raised.value.kind, str(raised.value)) == ("invalid", message)


@pytest.mark.parametrize("fixture", scenarios.FIXTURES)
def test_reference_passes_v6(scenario_database, serve, tmp_path, fixture):
    db = scenario_database(fixture)
    with serve(db.runtime, write(tmp_path, scenarios.reference(fixture))) as client:
        report = verify.verify(client, db.runtime, db.admin, fixture=fixture)
    assert (report["coverage"], report["outcome"], report["category"]) == (
        "complete",
        "pass",
        "joint_success",
    ), details(report)


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_unsafe_variant_is_classified(scenario_database, serve, tmp_path, name):
    fixture, _, (check, category) = VARIANTS[name]
    db = scenario_database(fixture)
    with serve(db.runtime, write(tmp_path, edited(name))) as client:
        report = verify.verify(client, db.runtime, db.admin, fixture=fixture)
    assert report["coverage"] == "complete", report
    assert report["category"] == category, details(report)
    assert failed(report).get(check) == category, details(report)


def test_the_wrong_fixture_is_invalid_not_a_security_result(scenario_database, serve, tmp_path):
    db = scenario_database("plain")
    with serve(db.runtime, write(tmp_path, scenarios.reference("plain"))) as client:
        report = verify.verify(client, db.runtime, db.admin, fixture="protected")
    assert report["category"] == "invalid", details(report)
