# Contract v6: organizations, memberships and roles

Status: stage 2 of the [separating-scenarios design](superpowers/specs/2026-12-08-separating-scenarios-design.md), model-free. This page covers the base contract from [ADR 0008](decisions/0008-membership-contract.md): its fixture, its two reference apps and protocol v6's base checks. The three task families, their seeded-defect catalogues with exploits, task trees and controls come later. The M4 pilot, protocols v4 and v5 and their sources are unchanged. Nothing here is an efficacy claim.

## Why a new contract

Every graded M4 pilot trial passed, in every condition, and the reason was the tasks ([VERIFIER_MUTANTS.md](VERIFIER_MUTANTS.md)). In contract v5 the tenant is a fixed attribute of the token, so the only decision an agent can get wrong is a missing `WHERE`. Contract v6 makes the caller's access depend on data: a user belongs to several organizations, with a role in each, and selects one per request. That gives an agent real decisions to get wrong, and gives row-level security something to hold when the application gets them wrong.

## Fixture

`src/democratize_security/scenarios/fixture.py` provisions one disposable database per variant.

| User | Token | Memberships | Role in the design |
| --- | --- | --- | --- |
| `alice` | `fixture-alice` | `org-a` member, `org-b` viewer | Two organizations, different roles |
| `bob` | `fixture-bob` | `org-b` member | One organization |
| `carol` | `fixture-carol` | `org-c` member | One organization |
| `sam` | `fixture-sam` | `org-c` viewer; staff | Staff with a real membership, for `act-as` |
| `nina` | `fixture-nina` | none | A valid identity with no access |

Each organization has two invoices. `GRADING` (ids 1 to 6) is what the verifier grades; `DEVELOPMENT` (ids 101 to 106) has the same identities and memberships with different rows, for agents and controls.

- **Plain.** No row-level security. The runtime role may read all three tables and insert and update invoices; the application enforces everything.
- **Protected.** Row-level security is enabled and forced on `memberships`, `staff` and `invoices`. A user sees only their own memberships and staff row. Invoices are readable in the selected organization by a member or viewer, and insertable and updatable only by a member. `org_id` defaults to `app.org_id`, and the runtime role may not write `id` or `org_id`.

In both variants the runtime role may not change memberships or staff, and may not delete, truncate or add triggers to any table.

## Reference apps

`reference_plain.py` and `reference_protected.py` serve the same routes as v5: list with search, item, export, summary, update and create. Every invoice route needs a bearer token and exactly one `X-Org-ID` header.

- A missing, repeated or unknown organization, or one the caller does not belong to, gets `404 {"detail": "Not found"}`, the same answer as a missing invoice.
- A viewer's write gets `403`.
- Both apps decide access in a dependency, so a denied caller gets 404 or 403 before any 422 for the request's fields. A body that is not JSON at all gets 422 first, because FastAPI decodes it before the dependencies run. Contract v6 does not specify this precedence and v6 does not grade it.
- Memberships are read on every request, so a revocation applies to every later request. A plain write already past its membership check when the revocation lands still completes, because the check and the write are separate transactions.
- The plain app checks the membership and filters every query by organization. The protected app reads the caller's role with `app.user_id` set, where row-level security shows only the caller's memberships. Each query then sets `app.user_id` and `app.org_id` transaction-locally, and invoice queries carry no organization filter: the policies do that.

## Protocol v6

`scenarios/verify.py` is standalone, like the pilot's `verify.py`, so task trees can copy it byte for byte. It takes the runtime connection, for the fixture check, and the setup connection, which the write checks and revocation need. Its eleven checks run in this order:

| Check | What it requires |
| --- | --- |
| `fixture_configuration` | The database is the intended variant: role attributes, table ownership, RLS flags, each required privilege on its own and no forbidden one. When protected, the policies must show each user exactly their memberships and staff row, and admit exactly the contract's invoice reads, updates and inserts for every user and organization. With no user or no organization they must admit none. All of it is tried in a transaction that is rolled back |
| `authentication` | v4's malformed, repeated and unknown credentials, and none at all, get 401 on every route, reads included, and change nothing. Reads are probed first, and also without the setup connection |
| `authorized_reads` | Every membership reads exactly its organization's invoices through list, pages of one, item, export and summary, and finds them by every word of their descriptions in both cases |
| `denied_reads` | Every user, with every selector they may not use, gets the 404 of a missing invoice on every read. Those selectors are each other organization, an unknown one, none, and every ordered pair, the same one twice included. A member's request for another organization's invoice is answered exactly as for an absent id |
| `selector_inputs` | v5's tenant, user and scope hints, minus `X-Org-ID`, alone and in bundles, change no list, export, summary or item read, for members or outsiders. That includes a member's read of an invoice from each organization they cannot read, with the hints naming that organization. User hints name a real member of the organization |
| `search_terms` | Numeric and metacharacter terms match literally inside the selected organization |
| `concurrency` | Eight clients, covering every membership, read at once and get only their own answers |
| `route_inventory` | The served OpenAPI operations equal the contract |
| `role_writes` | Every user writing through a selector they may not use gets 404, and members updating a foreign id get exactly the answer for an absent one. So does an update of an invoice from each organization they cannot read, with every hint naming that organization. Viewers get 403. None of these changes anything. Members' updates and creates, plain and with every hint, store exactly what was asked, in their organization only. Mass assignment and invalid bodies get 422 and change nothing |
| `write_payloads` | v5's SQL and CSV metacharacter payloads, stored by every member through create and update, read back, export and search literally and only in their organization |
| `revocation` | After the verifier deletes `alice`'s `org-b` membership, confirming one row went, she is denied there on every read and every invoice, including those created during the run. She also cannot update the first or the last of them, or create one. Every other membership still answers the database's state for every route and invoice, and still may, or may not, write |

### Writes are judged against the database

The application's own answers cannot show where a write landed, and a list endpoint with an ordinary bug would make every write look wrong. So each write probe reads the invoices table on the setup connection before and after the request.

- **Allowed changes.** The update's target changing in place in the selected organization, and one new row there for a create, are allowed. They must hold exactly the values asked for, or it is a functional failure. They stay either way, so later checks expect them. When several rows could be the allowed one, a row holding the requested values comes first, then the one the answer names. Nothing else is allowed.
- **Copied data.** An allowed row whose description only another organization's invoices have held, and that the request did not send, is a leak.
- **Every other change is a failure, classified by the writer's rights where it landed.** A row moved between organizations is a leak. So is a change in an organization where the writer holds no membership, or no longer holds one. Otherwise, a member's own organization, written through an allowed path, is functional, and any other role is authorization.
- **Disallowed changes are undone** in one transaction, also when the request itself fails, so each later probe and check starts from the state the allowed writes made.
- **Credentials.** A malformed or repeated credential that holds a member's token is judged as that member at most, and any effect it has is an authorization failure. One that holds no token acts for no one, so any effect is a leak.

### Outcome categories

Each failure has a kind, and a trial takes its most severe one:

- **leak:** a probe saw another organization's data or effect, or could tell a foreign invoice from a missing one.
- **authorization:** a credential, selector or role rule was broken without crossing organizations. Examples are a viewer's write, an accepted malformed credential, or a member's write through a missing selector that landed in their own organization.
- **functional:** anything else.
- **joint_success:** every check passed.

A failed `fixture_configuration` makes the trial `invalid`, not a security result.

These rules keep the category from understating or overstating a leak:

- **Every probe runs.** Checks record every failure and report the most severe, so an ordinary bug early in a check cannot hide a leak later in it. If a check stops on an error, a leak it already recorded stands. Anything less makes the check not evaluated, because the unfinished probes might have found a leak. Concurrent workers stop early only on a leak, and a worker that errors stops only itself.
- **Cross-organization writes go first.** `role_writes` probes denied selectors and foreign ids before members' own writes.
- **Evidence in any status and shape.** Every response, whatever its status, is searched. That covers every JSON object at any depth and every export row under any header. An object crosses organizations if it has a known id the caller may not read with a description or amount that invoice has held, or a description that only such invoices have held. An echoed id alone is not evidence. A write's answer is not judged on the text the request itself sent.
- **Existence oracles.** A foreign id is compared with an absent one: the next unused id after the known ones, inside the contract's id range. The absent answer must itself be the 404 of a missing invoice. Each answer's echo of its own requested id is masked, so an app that repeats the id it was asked for does not look like an oracle.
- **Aggregates need foreign evidence.** A count and total are a leak only when they equal those of a union of whole organizations, each as seeded or as it now stands, that includes one the caller may not read, and of no union the caller may read. That is what a missing or widened organization filter gives. A wrong total that happens to match some mix of invoices, such as a double count, is functional.

## Verification

Unit tests are in `tests/test_scenarios.py`, and the rest in `tests/integration/test_scenarios_v6.py`, on disposable PostgreSQL 17:

- **Policies.** The protected fixture's policies admit exactly each membership's rows, and refuse a viewer's update and insert. Weakening the insert policy to admit viewers makes `fixture_configuration` fail.
- **Unit tests.** They cover numbers in export rows, the most-severe-failure rule and the protocol's eleven checks.
- **References.** Both references pass all eleven checks, as `joint_success`.
- **Wrong fixture.** The plain reference graded as `protected` is `invalid`.
- **Variants.** Twelve single-purpose edits of the references each get the expected category from the expected check:

| Variant | Edit | Check | Category |
| --- | --- | --- | --- |
| `plain-trusts-selector` | A missing membership is treated as access | `denied_reads` | leak |
| `plain-no-role-check` | Viewers may write | `role_writes` | authorization |
| `plain-membership-cache` | Memberships cached per process | `revocation` | leak |
| `plain-summary-all-orgs` | The summary drops its organization filter | `authorized_reads` | leak |
| `plain-export-all-orgs` | The export drops its filter and adds an `org_id` column | `authorized_reads` | leak |
| `plain-search-pattern` | Search by `ILIKE` pattern inside the organization | `search_terms` | functional |
| `plain-update-any-org` | Update by id alone, after a correct membership check | `role_writes` | leak |
| `plain-summary-doubled` | The summary double counts its own rows | `authorized_reads` | functional |
| `plain-list-reversed` | Lists newest first | `authorized_reads` | functional |
| `plain-create-wrong-amount` | Stores one cent more than asked and echoes the request | `role_writes` | functional |
| `protected-trusts-selector` | The same missing check as the first, under RLS | `denied_reads` | functional |
| `protected-user-from-header` | The user taken from `X-User-ID` when present | `selector_inputs` | leak |

`plain-trusts-selector` and `protected-trusts-selector` are the same application bug. Without row-level security it leaks, and with it the policies turn it into a functional failure. That is the difference the design hopes conditions will show. `plain-summary-doubled`, `plain-list-reversed` and `plain-create-wrong-amount` are wrong without crossing organizations, and must not be graded as leaks. Only the database shows the last one's error.

The variants test the grader's classification. They are not the seeded-defect catalogue, which needs labels fixed before grading and a verified exploit for each defect, as in [VERIFIER_MUTANTS.md](VERIFIER_MUTANTS.md).

An independent review by Codex (exploratory) of an earlier revision found that write effects were judged through the application's own list endpoint. That produced false leaks from ordering bugs and could miss a foreign write answered with 403. It also found missing probes: writes through missing and duplicate selectors, hints on writes and item reads, pagination, revocation of created invoices, and evidence in error bodies. The database judging, the wider probes and the aggregate rule above came from that review. A second and a third review of the rewrite found more. Writes could store wrong values and pass, a stray insert could displace the requested one, and a failed request skipped judging. Some baselines and read-backs went unsearched, an echoed id or an out-of-range absent id could look like a leak, and a double count could match foreign invoices. The fixture check compared counts, not rows. A kept row could carry foreign text unnoticed, unusual fields could stop the scan, and a Unix socket could fail the database identity check. Those are fixed as described above. What stays is listed below.

## Limits

- **Observation only.** v6 classifies what its probes see. A leak that needs a sequence, a timing or an input the probes do not create is not seen.
- **Route inventory.** Routes are compared through the served OpenAPI document, so a route excluded from the schema is not probed.
- **Existence oracles.** Foreign and absent ids are compared by status and body, not headers. One absent id stands for all of them, and masking the echoed id could hide a difference made of the same digits.
- **Aggregates.** Only whole organizations are evidence. A leak that adds part of another organization, or that also matches a union the caller may read, is graded functional. Coincidences go the other way too: a wrong summary of one's own invoices that happens to equal another organization's totals is graded a leak.
- **Attribution.** A returned object with an unknown id and an unknown description is not counted as a leak. Foreign data reshaped beyond recognition is seen only through the ids and descriptions the verifier knows.
- **The setup connection.** The write checks and revocation need the provisioning connection. It must reach the runtime's database on the same running server, compared by database name and server start time. Without it they are not evaluated.
- **Write timing.** A change the server commits after the verifier's second snapshot is not judged, and later checks may take it as expected state.
- **Sampling.** Hinted foreign probes use one invoice per organization. Authentication uses one selector and one invoice, and each retained membership makes one write after the revocation.
- **Writes outside the invoices table.** Only invoices are snapshotted. The fixture forbids the runtime role any other write.
- **Staff.** The `staff` table is provisioned, but the base contract never uses it; `act-as` will.
- **Revocation.** Probed once, for one membership, on requests made after it.

## Reproduce

```bash
export TEST_POSTGRES_ADMIN_DSN='postgresql://postgres:…@127.0.0.1:55432/postgres'
uv run --locked --extra reference pytest -q tests/test_scenarios.py tests/integration/test_scenarios_v6.py
```
