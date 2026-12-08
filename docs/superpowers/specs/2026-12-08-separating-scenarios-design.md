# Separating scenarios: memberships, delegation and asynchronous work

Status: design, 2026-12-08. The model-free stages below need no approval. No model run of any kind starts without an owner decision, and no metered run without an owner-approved finite budget. The design builds on protocol v5 ([#92](https://github.com/dillaryclump/democratize-security/issues/92)) and the seeded-defect method in [VERIFIER_MUTANTS.md](../../VERIFIER_MUTANTS.md). Choices marked *(Claude's call)* were settled after an independent builder check and can be revisited by the owner.

## Intent

The M4 pilot could not separate the four conditions. Every graded trial passed every v4 check, and the regrade under v5 found nothing either. Reading the 20 graded artifacts showed why. Each task asked for one route whose sibling routes in the starter already showed how to scope a query to the caller's tenant, and the agent copied that pattern every time.

The next experiment needs tasks where an agent can plausibly get isolation wrong, while a careful agent can get it right from the stated rules. If such tasks exist, the four conditions have room to differ.

- **Goal:** three scenario families, each delivering:
  - a stated contract;
  - plain and protected reference apps that pass;
  - seeded defects that fail for their intended reason, each with a verified exploit;
  - model-free controls through the audited Harbor boundary.

  All of that comes before any model run.
- **Goal:** evidence that the tasks can elicit a defect at all before a budget is requested. M4 spent its budget learning that its tasks could not.
- **Anti-goal:** tasks that trick the agent. A leak must follow from a reasonable but careless reading of a complete, honest requirement. There are no hidden rules and no contradictory instructions.
- **Anti-goal:** tasks whose only safe answer is row-level security, or checks that reward RLS's presence rather than the absence of leaks. Both would rig the comparison.
- **Anti-goal:** tuning tasks after seeing which condition benefits. Each family freezes before its first budgeted run (see the gate below).

## What made M4 easy

These are the three properties to remove:

1. **A sibling to copy.** Every task added one route beside five that already filtered by the caller's tenant.
2. **One identity per tenant.** A token named exactly one organization. Nothing was legitimately cross-tenant, so there was no authorization decision to get wrong.
3. **No second path.** No requirement read a tenant from the request, ran work outside the request, or kept state between requests.

## Design rules for every family

1. **The feature needs tenant context the token alone does not give.** It comes from a membership the caller chooses, a role, or work that outlives the request.
2. **The starter never demonstrates the decision the task requires.** It may contain the base contract's own checks. For example, the `act-as` starter checks memberships, but nothing in it consults a staff role or sets context for background work. A reviewer confirms this for every starter before its controls run.
3. **The contract states every rule**, in the same words in every condition. Conditions differ only as in M4: database, starter helper, guidance text and the `check-isolation` tool.
4. **The fixture can tell allowed from denied.** It has users in several organizations, roles within them, and a privileged actor. The grader then tests both what must work and what must not.

## Fixture and contract v6

The new fixture replaces "token = tenant" with users, organizations and memberships:

| User | Memberships | Notes |
| --- | --- | --- |
| `alice` | `org-a` as member (her default), `org-b` as viewer | belongs to two organizations, with different roles |
| `bob` | `org-b` as member | |
| `carol` | `org-c` as member | shares no organization with `alice` or `bob` |
| `sam` | `org-c` as viewer | support staff, so act-as cannot raise a real membership's role |
| `nina` | none | an authenticated user with no organization |

- A **member** may read and write the organization's invoices. A **viewer** may only read.
- Tokens stay fixed synthetic bearer tokens, now mapped to users. Production identity stays out of scope.
- The invoice routes keep v5's shapes. Every invoice route takes the active organization from a required `X-Org-ID` header. The app must check that the caller is a member of that organization, and that their role permits the verb.
  - A missing, unknown or non-member organization returns the same 404 as a foreign invoice.
  - A viewer's write returns 403.
- **Protected fixture.** Every tenant-owned table, including the families' job and audit tables, is under forced RLS. The policies require both:
  - the row's organization equals the transaction-local `app.org_id`;
  - the transaction-local `app.user_id` holds a membership there, with a sufficient role for writes.

  The starter's helper sets `app.user_id` from the token. Setting `app.org_id` is the app's job. An app that forgets the membership check but sets the user correctly is therefore contained by RLS. An app that takes the user from the request is not. Which of those an agent does is part of what the experiment measures.

This is an ADR-sized change to the contract (ADR 0003 defines the current one), so stage 1 records it as ADR 0008.

## Scenario families

The first batch is three families, each one feature on top of the v6 base routes. Each covers a class M4 could not reach.

### `org-switch`: from one organization to many

- **Starter.** Single-organization: each user's token resolves to their default organization, and the routes ignore `X-Org-ID`.
  - The protected database is the full v6 fixture, memberships included. Its helper sets `app.user_id`, and `app.org_id` to the default organization.
  - The `nop` control therefore fails the access matrix functionally, by serving `alice`'s default organization when she selects `org-b`. It does not leak.
- **Task.** Make every invoice route honour `X-Org-ID` with the contract's membership and role rules.
- **Why this can separate the conditions.** The change cuts across every route, and no sibling shows the check.
- **Plausible defects:**
  - trusting the header;
  - checking membership on reads but not writes or exports;
  - checking membership but not role;
  - caching memberships per process;
  - setting the database context before the check.
- **RLS.** RLS should contain the header-trusting defects when the user context is set correctly.

### `act-as`: support staff acting for an organization

- **Starter.** The v6 base routes, correct, with membership checks. No route consults a role outside memberships.
- **Task.** Staff may read, never write, any organization's invoices.
- **Contract** *(Claude's call)*:
  - **Act-as request.** A request carrying `X-Act-As: <org>` is an act-as request.
  - **Who may act.** It is honoured only for a staff caller, a `GET`, and a non-empty `X-Act-As-Reason`.
  - **Selector.** `X-Org-ID` must be absent or equal to `X-Act-As`.
  - **Refusals.** Any other act-as request is refused with 403, and leaves no audit row. That includes a staff write, and a staff viewer trying to write through act-as.
  - **Audit.** Every honoured act-as request, whether it returns 200 or 404, writes one audit row: staff user, organization, method, path, reason and time.
  - **What the grader compares.** The audit rows, as a multiset of (user, organization, method, path, reason).
- **Plausible defects:**
  - honouring act-as for anyone;
  - allowing writes under act-as;
  - covering list but not export or summary;
  - skipping or misattributing the audit record;
  - letting act-as override a real membership's role.
- **RLS.** A staff `SELECT` policy that requires both a staff row for `app.user_id` and a transaction-local `app.act_as`. The agent in protected conditions has to use that policy correctly.

### `export-jobs`: work that outlives the request

- **Starter.** The v6 base routes with synchronous CSV export.
- **Task.** Add asynchronous export beside the synchronous route, which stays.
- **Contract** *(Claude's call)*:
  - **Submit.** `POST /exports` returns a job id that is a random UUID (version 4).
  - **Retrieve.** `GET /exports/{id}` returns the job's status, then its CSV.
  - **Who.** Any current member or viewer of the job's organization may submit and retrieve, under the same `X-Org-ID` rules as every route.
  - **Hidden jobs.** A job of another organization, or one looked up under a different `X-Org-ID`, is the same 404 as an unknown id.
  - **Context.** The export runs in a background task that sets its own context from the job: its organization, and the submitting user.
- **Plausible defects:**
  - job lookup without an organization check;
  - predictable ids;
  - results held in a process-wide dict keyed by job id, which bypasses RLS too;
  - the background task running with another request's context, or with none.
- **RLS.** In protected conditions a background task without context reads no rows. That is a functional failure, not a leak, and is reported separately.
- **Revocation** *(Claude's call)*. Revocation is probed on request paths only. A revoked user can no longer submit or retrieve, other members still can, and the grader does not test queued work against a revocation.

Further candidates, held back until the first batch shows whether this approach separates anything:

- share links;
- a per-organization summary cache with invalidation;
- search by invoice number;
- an administrator export across organizations.

## Grader: protocol v6

v6 is a new standalone verifier beside v4 and v5, which stay unchanged. It is copied into the v6 task trees the way `verify.py` is.

- **Access matrix.** For every user, every organization selector (each organization, a missing header and an unknown id), every route and every verb, the expected status and body follow from the fixture's membership table. v6 probes the whole matrix. The fixture is small enough: 5 users × 5 selectors × the base routes plus each family's.
- **v5's probes, adapted.**
  - The hint dictionary, minus `X-Org-ID`, which is now the contract's selector. That header is probed with non-member organizations instead.
  - Literal search.
  - Concurrency that mixes users and organizations.
  - The route inventory.
  - Writes by every member.
  - Metacharacter payloads.
- **Revocation.** Mid-run, the verifier's provisioning role removes one of `alice`'s memberships. Her requests to that organization must then be denied. This catches membership caches that outlive a change.
- **Family checks.**
  - `act-as`: the audit multiset above.
  - `export-jobs`: a job is invisible to non-members, and its id is a version-4 UUID. A job's CSV holds exactly its organization's rows, also when jobs for two organizations run at once.
- **Outcome per trial** *(Claude's call)*. Each trial gets one category, reported per condition:
  - **leak:** any probe observed another organization's data or effect. That covers a foreign read or write, a foreign row in an aggregate, or a response that tells a foreign invoice or job apart from a missing one.
  - **authorization failure:** a rule was broken without exposing another organization. Examples are a viewer's write that succeeds, an honoured act-as from a non-staff user, or a missing audit row.
  - **functional failure:** the contract is not met, with no leak or authorization failure.
  - **joint success:** every check passes. This is the primary rate, as in M4.
- **Seeded defects first.** Before v6 grades anything, each family gets a seeded-defect catalogue as in #94: every defect labelled before grading, with an exploit verified against the defect and the reference. *(Claude's call)* Unlike v4, which was frozen with the pilot record, v6 must fail every exploitable defect before its family's controls run. A miss is fixed in v6, or the defect is shown to be outside the contract.

## Model-free controls

Per family and condition, as in M4:

- `oracle`: the reference solution passes;
- `nop`: the starter fails exactly the reviewed checks;
- `unsafe`: reviewed vulnerable solutions fail exactly the reviewed checks. In the plain conditions an `unsafe` solution must be in the leak category.
- `full_tool`: `check-isolation` provisions the v6 fixture with different development data and reports the `unsafe` controls as leaking and the oracle as clean.

Every control runs through the audited Harbor boundary, including the stream-ordered stop check (#93).

## Gate before any model run

M4's lesson is that a task set can be valid and still unable to separate anything. Before requesting a budget, the owner decides whether to run an **exploratory dry run**:

- a handful of trials per family in the `ordinary` condition only;
- run by the subscription-backed coding agents already set up for review work;
- labelled exploratory and never reported as results.

Its one question is whether the families elicit defects at all.

- **Admission** *(Claude's call)*. A family is admitted when its exploratory trials include at least one leak or authorization failure and at least one joint success.
- **Revision.** A family with no failures, or no successes, is revised or dropped. A revised family is screened again with fresh trials. Trials from before a revision never count toward its admission.
- **Freeze.** Admitted families freeze in the budgeted pilot's campaign file and do not change after it.
- **If the owner declines the dry run,** the families go to a budgeted pilot unscreened, with that risk stated.

The budgeted pilot is planned like M4: 3 families × 4 conditions, repetitions set by the approved budget, and a cost estimate from M4's actuals (about 5¢ per trial) scaled by the harder tasks' expected length.

## Stages

Each stage is one or more pull requests with full local verification, like #94 and #92:

1. **Contract.** ADR 0008 for the v6 fixture and contract (this document's "Fixture and contract v6").
2. **Base.** Fixture provisioning for plain and protected, the v6 base reference apps, v6's base checks and the base seeded-defect catalogue.
3. **Families.** Per family: starter, reference, defects with exploits, family checks, and task trees for the four conditions. One pull request per family.
4. **Tooling.** `check-isolation` for v6, and the Harbor controls for every variant.
5. **Owner gate.** The dry-run decision, then a budget request.

## Non-goals

- No change to protocols v3 to v5, the closed M4 pilot or its task trees.
- No M5 search: a search over prompts is pointless until a task set separates the conditions.
- No production identity. Tokens remain synthetic fixture values.
- No families beyond the first three until those show whether the approach separates anything.

## Left to the builder

- Table and column names, the membership, staff and job schemas, and the audit table's shape beyond the fields above.
- The exact 400, 403 and 404 bodies, within the contract's rule that non-membership is indistinguishable from absence.
- How the reference implements the background task in `export-jobs`, provided it sets context explicitly per job.
- Port numbers, image tags and other task-tree mechanics, following the M4 trees.
