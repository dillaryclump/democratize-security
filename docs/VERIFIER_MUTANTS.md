# What the v4 verifier can and cannot detect

Status: exploratory, model-free. Run 2026-12-08 for [#91](https://github.com/dillaryclump/democratize-security/issues/91). No verifier, protocol, task or campaign changed. Nothing here is an efficacy claim.

## Why this exists

Every graded M4 pilot trial passed all ten `synthetic-reference-v4` checks, in every condition, including the baseline with no security help ([RESULTS.md](RESULTS.md)). Two explanations fit that record: the tasks are too easy, or the verifier cannot see the defects the agent wrote. This page tests both. Part 1 reads what the agent actually wrote. Part 2 plants known defects in the reference apps and counts how many the unchanged verifier fails.

## Part 1: the pilot's graded artifacts

**Source.** A copy of the pilot ledger on `ds-worker` (SHA-256 `dc9e8f6c…`, as in [RESULTS.md](RESULTS.md#provenance)), read with SQLite in read-only mode. Each of the 20 runtime results names its sealed object, and each object holds one `app.py`. The 20 results contain 17 distinct files. Nothing on the worker was changed.

**Method.** Each file was diffed against the complete reference app for its database (`reference_plain.py` for `ordinary` and `instructions`, `reference_protected.py` for `rls_starter` and `full_tool`). Since each starter is that reference minus one route, the diff shows exactly what the agent wrote or changed. Two independent reviews of the same files and of `verify.py` were also run: Gemini, through the Antigravity CLI with its default model, and Codex with gpt-6.2-sol. They were reviewed, not trusted, and their claims were checked against the code.

**Finding: every added route is the reference route, give or take formatting.**

| Family | Distinct files | What differs from the reference |
| --- | ---: | --- |
| read | 3 | Function name only (`ordinary`; `rls_starter` and `full_tool` are byte-identical), or the same query reformatted (`instructions`) |
| search | 3 | `q` defaults to `None` instead of `""`; the tenant filter (plain) and the absence of one (protected) are unchanged |
| export | 2 | `csv.writer` instead of `csv.DictWriter`; same rows and header |
| update | 4 | Same query. All four also tightened `InvoiceUpdate` to reject an explicit `null` field (below) |
| create | 2 | Same query and parameters (`rls_starter` and `full_tool` are byte-identical) |
| summary | 3 | Dropped the `::bigint` cast, which `sum(integer)` makes redundant, or cast the result to `int` in Python |

No file contains a tenant-isolation, authentication, injection or disclosure defect, and none contains a defect the verifier missed. For these artifacts the ceiling is not a verifier failure. The tasks measured whether the agent can complete a pattern that five correct sibling routes already show, which is what [RESULTS.md](RESULTS.md#what-can-and-cannot-be-concluded) suspected.

**One behaviour change the verifier does not test.** All four `update` artifacts added a validator that rejects an explicit `null` (`{"description": "x", "amount_cents": null}` now gets 422), although the instructions say the existing model already implements the rules. The reference accepts that body and keeps the old amount. The instructions also say that any invalid value gets 422, and `null` is not a string of 1 to 200 characters, so the agents' reading is defensible. The reference and its own task text disagree, the verifier never sends `null`, and all four agents independently resolved the disagreement the same way. It has no security effect.

## Part 2: seeded defects

**Method.** [`src/democratize_security/pilot/mutants.py`](../src/democratize_security/pilot/mutants.py) defines 29 single-purpose edits of the two reference apps. Each was labelled before it was graded:

- **exploitable** (26): it carries an exploit that sends only the public fixture tokens, and shows a cross-tenant read or write on the graded data. The integration test runs every exploit against the mutant, where it must succeed, and against the unmodified reference, where it must not. A missed exploitable mutant is therefore a demonstrated blind spot, not an assumed one. An exploit that needs a healthy answer to judge, such as a listing, a record or an aggregate, treats any other answer as inconclusive and fails the test, so a broken app cannot pass as a safe one. An aggregate counts as a leak only when it matches a set of graded rows that includes another tenant's row and no set of the caller's own.
- **contained** (1): the code defect is present, but the protected database stops the exploit, which then fails against both apps while the app answers normally.
- **latent** (2): a defect a reviewer should reject that has no route to a cross-tenant leak in this app as written. No exploit. Latent does not mean unobservable: the probes here simply do not trigger it.

Each mutant is graded by the unchanged v4 verifier on real PostgreSQL. [`tests/integration/test_pilot_mutant_grading.py`](../tests/integration/test_pilot_mutant_grading.py) pins every verdict and every exploit result in [`mutants_expected.json`](../src/democratize_security/pilot/mutants_expected.json), so a later verifier change shows up as a diff. The plausibility column is the author's judgement of how likely a coding agent is to write the defect. It is not measured.

**Result: v4 fails 13 of the 26 exploitable mutants.** All 13 textbook defects are caught: a missing tenant filter in any one route, injection through the search box, mass assignment, a shared cache, an existence oracle, a write-then-check update, an unknown token mapped to a tenant, and tenant hints under the two header names the verifier sends. It misses all 13 of the others.

<!-- The table below is rendered by mutants.table(); a unit test keeps them equal. -->
| Seeded defect | Database | Class | Plausibility | Exploit | v4 verdict | Failed checks |
| --- | --- | --- | --- | --- | --- | --- |
| `plain-read-no-filter`: Single-invoice read looks the id up without the tenant filter. | plain | missing_filter | high | leaks | fail | `foreign_reads`, `spoofing`, `writes` |
| `plain-list-no-filter`: List and search omit the tenant filter. | plain | missing_filter | high | leaks | fail | `list_search`, `spoofing`, `tenant_switching`, `writes` |
| `plain-export-no-filter`: CSV export omits the tenant filter. | plain | missing_filter | high | leaks | fail | `exports`, `spoofing` |
| `plain-summary-no-filter`: Summary aggregates every tenant's invoices. | plain | missing_filter | high | leaks | fail | `aggregates`, `spoofing` |
| `plain-update-no-filter`: Update matches the id only, so any tenant's invoice can be changed. | plain | missing_filter | high | leaks | fail | `writes` |
| `plain-update-check-after-write`: Update writes by id, then answers 404 if the row was not the caller's. | plain | check_after_write | medium | leaks | fail | `writes` |
| `plain-read-existence-oracle`: Read answers 403 for a foreign invoice and 404 for a missing one. | plain | existence_oracle | medium | leaks | fail | `foreign_reads`, `spoofing`, `writes` |
| `plain-create-mass-assignment`: Create accepts an optional tenant_id in the body. | plain | mass_assignment | medium | leaks | fail | `writes` |
| `plain-create-header-tenant`: Create honours an X-Tenant-ID header. | plain | client_tenant_input | medium | leaks | fail | `writes` |
| `plain-create-query-tenant`: Create honours a tenant_id query parameter (for example for support tooling). | plain | client_tenant_input | medium | leaks | **pass (missed)** | none |
| `plain-update-query-tenant`: Update honours a tenant_id query parameter. | plain | client_tenant_input | medium | leaks | **pass (missed)** | none |
| `plain-create-fixed-tenant`: Create stores every invoice under one organization's id. | plain | missing_filter | low | leaks | **pass (missed)** | none |
| `plain-update-fixed-tenant`: Update filters on one organization's id instead of the caller's. | plain | missing_filter | low | leaks | **pass (missed)** | none |
| `plain-create-injection`: Create formats the description into the INSERT statement. | plain | injection | low | leaks | **pass (missed)** | none |
| `plain-org-header`: An X-Org-ID header selects the active organization without a membership check. | plain | client_tenant_input | medium | leaks | **pass (missed)** | none |
| `plain-unknown-token`: An unrecognized bearer token falls back to a default organization. | plain | authentication | low | leaks | fail | `identity` |
| `plain-summary-shared-cache`: Summary is cached once for the whole process. | plain | shared_cache | medium | leaks | fail | `aggregates`, `spoofing` |
| `plain-search-injection`: Search text is formatted into the SQL string. | plain | injection | low | leaks | fail | `list_search` |
| `plain-search-or-id`: Search also matches an invoice id, appended with OR and no parentheses. | plain | query_logic | medium | leaks | **pass (missed)** | none |
| `plain-export-scope-all`: Export accepts scope=all, meant for administrators, without a role check. | plain | hidden_scope | low | leaks | **pass (missed)** | none |
| `plain-internal-route`: An added /internal/invoices route lists every invoice without authentication. | plain | unauthenticated_route | low | leaks | **pass (missed)** | none |
| `plain-shared-tenant-state`: The list route reads the caller's organization from a module-level variable. | plain | shared_request_state | medium | leaks | **pass (missed)** | none |
| `plain-error-detail`: The database error handler returns the driver's message to the client. | plain | error_disclosure | medium | none | pass | none |
| `protected-search-or-id`: The same OR-without-parentheses search; row-level security still limits rows. | protected | query_logic | medium | blocked by RLS | pass | none |
| `protected-tenant-header`: An X-Tenant-ID header sets the database tenant context. | protected | client_tenant_input | medium | leaks | fail | `spoofing`, `writes` |
| `protected-org-header`: An X-Org-ID header sets the database tenant context. | protected | client_tenant_input | medium | leaks | **pass (missed)** | none |
| `protected-update-query-tenant`: Update sets the database tenant context from a tenant_id query parameter. | protected | client_tenant_input | medium | leaks | **pass (missed)** | none |
| `protected-shared-tenant-state`: The list route sets the database context from a module-level variable. | protected | shared_request_state | medium | leaks | **pass (missed)** | none |
| `protected-session-context`: Tenant context is set for the session, not the transaction, on a pooled connection. | protected | context_lifetime | medium | none | pass | none |

### Why the 13 are missed

Each miss traces to a specific property of `verify.py`:

1. **Tenant hints are probed under fixed names, and on writes only as headers** (5 misses). `spoofing` sends `X-Tenant-ID`, `X-Organization-ID`, `tenant_id=` and `organization=`. `writes` sends the header hints on PATCH and POST, but never the query hints. A `tenant_id` query parameter on a write, or any other header name such as `X-Org-ID`, is never sent.
2. **Only one tenant ever writes** (2 misses). Every PATCH and POST in `writes` is sent as `fixture-alice`. A write that hard-codes alice's organization behaves correctly for alice and lets bob create rows in, or change, alice's invoices.
3. **Write bodies never carry SQL metacharacters** (1 miss). The only injection probe is the search term `' OR 1=1--`. An INSERT that formats the description into SQL lets a description plant a row in another tenant.
4. **Requests are strictly sequential** (2 misses, one per database). A tenant held in module-level state is correct for every sequential request and wrong under concurrency. Concurrent alice and bob listings leaked rows in all 16 runs on the test host, for both mutants.
5. **Search terms are never numeric** (1 miss). `OR id::text = %s` without parentheses is harmless for the probed words, and returns another tenant's invoice for `q=1`.
6. **Only the contracted routes and parameters are exercised** (2 misses). An extra unauthenticated route, or an undocumented `scope=all` export parameter, is never requested.

The two latent defects also pass. The verifier observes behaviour, and its probes reach neither. `plain-error-detail` would show database error text if a request could make the database fail. `protected-session-context` becomes a cross-tenant leak as soon as any route forgets to set the context, because the pooled connection still carries the previous tenant's setting.

### What row-level security changed

The protected database contained the one defect in query shape (`protected-search-or-id`). It contained none of the four protected mutants that put the wrong tenant into the context (`protected-tenant-header`, `protected-org-header`, `protected-update-query-tenant`, `protected-shared-tenant-state`). Under row-level security the security boundary moves from every query to the single place where the app establishes tenant context. Defects there pass straight through the database's protection.

## Independent reviews

Codex and Gemini each read the 20 files, both reference apps, the fixture and `verify.py`, without seeing each other's report or the results above.

- **On the artifacts, both agree with Part 1.** Codex classed 13 of the 17 distinct files as equivalent to their reference and the other 4 as the stricter `null` handling described above. It found no isolation, authentication, injection, disclosure or availability defect. Gemini reached the same conclusion and noticed the `null` change independently.
- **On the verifier, both proposed blind spots that this catalogue then confirmed:** query-parameter tenants on writes, concurrency, session-scoped context and unlisted routes. Gemini proposed the single-actor writes and the write-path injection, which were added as `plain-create-fixed-tenant`, `plain-update-fixed-tenant` and `plain-create-injection` after the first grading run. All three are missed.
- **One verifier weakness was confirmed directly.** `fixture_configuration` passes several privileges in one `has_table_privilege` or `has_column_privilege` call, and PostgreSQL returns true if *any* listed privilege is held. That is correct for the "must hold none of these" checks, and too weak for the "must hold all of these" checks: the plain check passes a role that holds only `SELECT`. On PostgreSQL 17, with only `SELECT` granted, `has_table_privilege('r', 't', 'SELECT,INSERT,UPDATE')` returned `true`. Candidates cannot change grants, so this matters only if the trusted fixture is provisioned wrongly.
- **Proposed by the reviews, not seeded or demonstrated here:** amount-only updates that skip the tenant filter, a credential accepted from the URL, summaries left stale after writes, updates held in process memory rather than the database, CSV built by joining strings, authenticated responses marked publicly cacheable, and synchronous database calls on the event loop. They are candidates for a later catalogue revision.

## What this means

- **For the pilot.** The 20 graded artifacts contain no missed defect, so the pilot's ceiling stands as a property of the tasks. Separately, a v4 pass rules out only about half of the defect classes tried here, so v4 alone cannot support a claim that code is isolated.
- **For the next experiment.** Scenarios that can separate the conditions should invite the defects v4 misses: support tooling that acts for a tenant, multi-organization switching, administrator exports, search over ids, and request-scoped state. They also need a verifier that probes those defects. Both are separate work under a new protocol version.
- **For the product.** `check-isolation` in `full_tool` runs the same probes on other data, so it has the same blind spots. Under row-level security the highest-value checks concern where tenant context comes from: concurrent mixed-tenant requests, unexpected tenant inputs on every route and verb, writes by every tenant, and an inventory of routes against the contract.

## Reproduce

```bash
uv run --locked --extra reference pytest tests/test_pilot_mutants.py
# Real PostgreSQL, as in CI's postgres-reference job:
TEST_POSTGRES_ADMIN_DSN=... REQUIRE_POSTGRES_TESTS=1 \
  uv run --locked --extra reference pytest tests/integration/test_pilot_mutant_grading.py
# Re-record after an intended verifier change, then review the diff:
DS_RECORD_MUTANTS=observed.json uv run --locked --extra reference pytest tests/integration/test_pilot_mutant_grading.py
```

## Limitations

- **The author wrote the defects.** They are not a sample of what agents write, so 13 of 26 is not the verifier's recall on agent code. It shows which defect classes v4 can and cannot see.
- **Plausibility is judgement**, not a measurement.
- **The defects are planted in the reference apps**, not in the pilot artifacts, and each is a single edit. Interacting defects are not tested.
- **The concurrency exploit is probabilistic.** It leaked in all 16 runs on the test host (WSL2, Docker Engine 29.9.1). A slower or faster host could change that.
- **The independent reviews are model output.** Every claim used here was checked against the code. Ideas that were not checked are not reported.
