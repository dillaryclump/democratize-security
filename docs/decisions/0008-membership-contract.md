# ADR 0008: Users, memberships and roles in the synthetic contract

Status: proposed, 2026-12-08. Nothing implements it yet. See the
[separating-scenarios design](../superpowers/specs/2026-12-08-separating-scenarios-design.md).

## Problem

ADR 0003's fixture maps each bearer token to exactly one organization. Nothing
in that world is legitimately cross-tenant, so no task built on it can ask an
agent to make an authorization decision. The M4 pilot showed the result: every
agent copied an existing tenant filter and every trial passed. Protocols v4
and v5 cannot test delegation, membership switching or administrator access
for the same reason.

## Decision

A new contract, v6, beside ADR 0003's, which stays as the record of v3 to v5:

- **Identity.** Tokens map to users, not organizations. They remain fixed
  synthetic values, unsuitable for production.
- **Memberships.** A user belongs to zero or more organizations, as a
  `member` (read and write) or a `viewer` (read only). Staff is a separate
  flag on a user.
- **Selection.** Every invoice route takes the active organization from a
  required `X-Org-ID` header. The app checks that the caller is a member of
  that organization and that their role permits the verb.
- **Responses.** A missing, unknown or non-member organization returns the
  same 404 as a foreign or absent invoice. A viewer's write returns 403. The
  response shapes stay as in ADR 0003.
- **Protected fixture.** Forced RLS on every tenant-owned table. Policies
  require both that the row's organization equals transaction-local
  `app.org_id`, and that transaction-local `app.user_id` holds a membership
  there, with a sufficient role for writes. The starter helper sets
  `app.user_id` from the token. Setting `app.org_id` is left to the app.
- **Grading.** Protocol v6, a new standalone verifier. It probes the whole
  access matrix of users, organization selectors, routes and verbs, and
  revokes a membership mid-run.

## Consequences

- **An authorization decision exists.** A task can now require one that the
  starter does not demonstrate, which M4's tasks could not.
- **RLS has something to contain.** Under the protected fixture it bounds an
  app that skips its membership check but sets the user correctly. It does not
  bound one that takes the user from the request. That makes the difference
  between conditions measurable rather than built in.
- **Nothing existing changes.** v3 to v5, the closed pilot and its task trees
  are untouched. v6 needs its own fixture provisioning, reference apps,
  seeded-defect catalogue and controls before any model run.
- **Identity is still synthetic.** Production identity remains undecided.
