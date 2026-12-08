# Current status and next handoff

Updated: 2026-12-08 UTC. This page describes main at `ac00470` plus contract v6's base. Main holds the verifier research of [#91](https://github.com/dillaryclump/democratize-security/issues/91) and [#92](https://github.com/dillaryclump/democratize-security/issues/92), the audit fix for [#93](https://github.com/dillaryclump/democratize-security/issues/93) and the separating-scenarios design. Contract v6's base adds a fixture, two reference apps and verifier protocol v6, with their tests and a write-up, and changes no task or existing protocol. The previous page is archived verbatim in [STATUS_HISTORY.md](STATUS_HISTORY.md).

Check live [issues](https://github.com/dillaryclump/democratize-security/issues) and [PRs](https://github.com/dillaryclump/democratize-security/pulls) before claiming work. [COORDINATION.md](COORDINATION.md) defines the ownership convention.

## Where the project stands

| Gate ([ROADMAP.md](ROADMAP.md)) | State | Evidence |
| --- | --- | --- |
| Foundation | Done | Offline contracts, planner and CLI |
| M0 Contract | Accepted for the synthetic scope | Owner review 2026-10-17, recorded in #19. Production identity is unresolved |
| M1 Verifier | Done | [REFERENCE.md](REFERENCE.md), CI job `postgres-reference` |
| M2 Runner | Done, owner-accepted 2026-10-20 | #19, [APPLICATION_TASKS.md](APPLICATION_TASKS.md), [WORKER_HOST.md](WORKER_HOST.md) |
| M3 Persistence | Partial | Store v8 is built and used by the live runs. Recovery after a crash is still manual |
| M4 Pilot | Run once, **closed incomplete** | 20 of 48 trials graded, 1 interrupted, 27 not run. The owner closed it as reported on 2026-11-16. [RESULTS.md](RESULTS.md) |
| M5 Search, M6 Confirmation, M7 Product pilot | Not started | |

**No benefit of the security integration has been demonstrated.** Every graded pilot trial passed every check in all four conditions, so the data shows no difference between them.

## Open items that need the owner

1. **The closed pilot's ledger is unreconciled.** The worker's virtual machine stopped on 2026-10-23 at about 19:47 UTC, during trial 21. The owner closed the pilot as reported on 2026-11-16, so the remaining 27 trials will not run. In the pilot ledger, attempt `pilot-invoice-create-instructions-r1` is still in phase `running` with one open model request and a held 101¢ reservation. The owner confirms the exact ledger change before it is made. See [RESULTS.md](RESULTS.md).
2. **Costs are unreconciled.** Settled costs (27¢ calibration, 107¢ pilot) are upper bounds and have not been compared with the provider bill.
3. **Worker cleanup.** As observed on 2026-11-16, `ds-worker` still holds three exited containers from the interrupted trial. The unarchived job directories under `.research/pilot` were last observed on 2026-11-15. Nothing was changed there.
4. **The task set does not separate the conditions** for the model tested. The graded artifacts contain no missed defect: each agent completed a route that the starter's sibling routes already showed. Separately, v4 fails only 13 of 26 seeded exploitable defects ([VERIFIER_MUTANTS.md](VERIFIER_MUTANTS.md)). A [design](superpowers/specs/2026-12-08-separating-scenarios-design.md) for harder scenarios, and [ADR 0008](decisions/0008-membership-contract.md), its contract, are proposed. Their model-free base is built ([SCENARIOS.md](SCENARIOS.md)). Running agents on them needs the owner's decision and a budget.
5. **Production identity** remains undecided. The fixture's fixed bearer tokens are not authentication.
6. **Thirteen Dependabot PRs** are open and unreviewed: seven version bumps (#3, #73, #74, #76 to #79) and six security updates (#83, #86 to #90). Security updates were enabled on 2026-11-15, and #90 superseded #82. Branches opened before the `full_tool` image fix fail their pilot CI jobs until they are rebased.
7. **179 Dependabot alerts are open**, in five packages: `certifi` (critical, 82 manifests), `opentelemetry-api` (medium, 55 manifests), `filelock` (40 alerts in `uv.lock`: 1 high, 13 medium, 26 low), `semver` (1 high) and `pytest` (1 medium). Most are one pinned requirement repeated across the task directories. Updating the pinned files under `tasks/pilot/` changes the task digests that `campaigns/pilot.v2.json` pins, so the campaign must be re-pinned in the same change.
8. **The test VM's clock is unstable.** On the WSL virtual machine that runs the test environment and `ds-worker`, the `tsc` clock source runs about 8% fast and `systemd-timesyncd` steps it back about 2.5 s every 32 s, so in-VM timeouts are about 8% short. The Harbor audit no longer depends on that clock ([#93](https://github.com/dillaryclump/democratize-security/issues/93)). A likely fix is `clocksource=hyperv_clocksource_tsc_page` in `.wslconfig`'s `kernelCommandLine`. Applying it restarts WSL and stops `ds-worker`, so it is the owner's decision.

## Implemented capabilities

- **Campaign contracts and planner.** Offline validation and deterministic planning (`research validate`, `plan`, `seal`, `inspect-artifact`). See [CONTRACTS.md](CONTRACTS.md).
- **Reference apps.** A synthetic FastAPI invoice API with reads, list/search, CSV export, update, create and summary. One variant is protected by forced PostgreSQL RLS and a restricted role, and one isolates tenants in application code against a plain database. See [REFERENCE.md](REFERENCE.md).
- **Independent verifier.** HTTP and database checks with complete accounting. Protocol `synthetic-reference-v3` has 8 required checks; `synthetic-reference-v4` has 10 and adds writes and aggregates. `synthetic-reference-v5` has 17: the v4 checks plus tenant hints on every route and verb, literal and numeric search, concurrent mixed-tenant requests, a route inventory, writes by every tenant and metacharacter round-trips. No task uses v5 yet. `synthetic-reference-v6` grades contract v6 (organizations, memberships and roles) with 11 checks. It judges writes against the database and classifies each trial as a leak, an authorization failure, a functional failure or a joint success ([SCENARIOS.md](SCENARIOS.md)). No task uses v6 yet. Reviewed unsafe controls must fail for their intended reason. See [VERIFIER_MUTANTS.md](VERIFIER_MUTANTS.md) for what v4 and v5 can and cannot detect.
- **Harbor tasks.** One policy task and three application tasks under `tasks/harbor/`, and 24 generated pilot variants under `tasks/pilot/` (6 families × 4 conditions). Pinned to Harbor 0.24.0. See [APPLICATION_TASKS.md](APPLICATION_TASKS.md).
- **Evaluation boundary.** Separate candidate containers with no network, a trusted collector that runs after the agent stops, sealed artifacts, sealed replay in a fresh verifier, nonce-bound evidence and a host-observed boundary audit (policy v5) with bounded container storage. Host acceptance rejects a trial where the agent forced Harbor's unfiltered artifact fallback. See [HARBOR_AUDIT.md](HARBOR_AUDIT.md) and [SEALED_REPLAY.md](SEALED_REPLAY.md).
- **Dedicated worker.** A root helper gives each Harbor job its own 64 MiB filesystem when `DS_WORKER_HOST_REQUIRED=1`. See [WORKER_HOST.md](WORKER_HOST.md).
- **Ledger (store v8).** SQLite with immutable events: plans, attempts, budget reservations and settlement, artifact and evidence bindings, verification intent, controller generations with write fencing, the runtime attempt lifecycle, authenticated result admission, restore fences and per-request model metering. Unknown costs keep their holds. See [PERSISTENCE.md](PERSISTENCE.md), [EVIDENCE.md](EVIDENCE.md), [RUNTIME_AUTH.md](RUNTIME_AUTH.md) and ADRs 0004 to 0007.
- **Backup and restore.** Verified offline backup of the ledger and its objects, version 8 only. See [BACKUP.md](BACKUP.md).
- **Recovery decisions.** A pure function that turns a crash observation into inspection advice. It changes no state. See [RECOVERY.md](RECOVERY.md).
- **Model access.** A controller-side broker serves Harbor's Terminus2 agent over a private socket, meters every request and keeps the provider key out of the Harbor environment. Model-free tests cover the agent loop and the metered path in CI (`terminus-conformance`, `metered-dry-run`). See [CALIBRATION.md](CALIBRATION.md), [MODEL_BATCH.md](MODEL_BATCH.md) and [TERMINUS_CONFORMANCE.md](TERMINUS_CONFORMANCE.md).
- **Pilot.** Four conditions, six families, the `check-isolation` self-check for `full_tool`, model-free controls for every variant, the runner `scripts/pilot.py` and the report `scripts/pilot_report.py`. The protocol is pre-registered in [PILOT_PROTOCOL.md](PILOT_PROTOCOL.md). `campaigns/pilot.v1.json` is the campaign that ran and is kept unchanged. `campaigns/pilot.v2.json` restates it over the current task trees and has no approved budget, so the runner refuses `--live`.

## Evidence

| What | Revision | Result |
| --- | --- | --- |
| CI on main, 2026-10-23 | `c05e58d`, run [40001476306](https://github.com/dillaryclump/democratize-security/actions/runs/40001476306) | All 16 jobs passed |
| CI on #81, 2026-11-15 | `bcbd8d7`, run [43755057920](https://github.com/dillaryclump/democratize-security/actions/runs/43755057920) | 9 of 16 jobs passed. `metered-dry-run` and the six `pilot-controls` jobs failed at the `full_tool` image build (#84). Two unrelated branches based on `c05e58d` fail the same jobs |
| CI on #85, 2026-11-17 | `3e788c0`, run [44022252648](https://github.com/dillaryclump/democratize-security/actions/runs/44022252648) | All 16 jobs passed |
| Full suite and pilot controls on the test host, for #85 | `3e788c0`, 2026-12-08 | 1,434 passed, none skipped. 84 of 84 control trials accepted. One audit failed on the first `invoice-search` run because the test VM's clock stepped backward ([#93](https://github.com/dillaryclump/democratize-security/issues/93)), and the family passed 14 of 14 when rerun |
| Seeded defects graded by protocol v4, on the test host | #94, 2026-12-08 | 29 defects. v4 fails 13 of the 26 exploitable ones; every exploit leaks against its mutant and not against the reference. Exploratory, model-free |
| Full suite on the dedicated worker | `c05e58d`, 2026-10-23 | 1,429 passed, none skipped, with real PostgreSQL, Docker and Harbor |
| Pilot controls on the dedicated worker | `c05e58d`, 2026-10-23 | 84 of 84 control trials accepted and audited |
| Calibration, live | `1f83ca6`, 2026-10-23 | 6 of 6 pass and complete, 27¢ upper bound |
| Pilot, live, incomplete | `c05e58d`, 2026-10-23 | 20 graded and passed, 1 interrupted, 27 not run, 107¢ upper bound |

Each row applies only to its named revision. A green job, merged code and owner acceptance are separate facts. Earlier observations, failures and evidence are preserved in [STATUS_HISTORY.md](STATUS_HISTORY.md).

## Owner decisions on record

| Date | Decision | Where |
| --- | --- | --- |
| 2026-10-17 | Synthetic scope and contract defaults approved | #19 |
| 2026-10-20 | Bounded dedicated-worker evidence accepted, with two documented verifier gaps as residual limitations for the synthetic public scope | #19 |
| 2026-10-20 | $10 model-only cap for the six-trial calibration. Used: 27¢ settled | #57 |
| 2026-10-23 | $15 hard model-only cap for the 48-trial pilot on `gpt-6.1-sol`. Used: 107¢ settled, and 101¢ still held by the interrupted attempt | #57 |
| 2026-11-15 | Apache-2.0 license | [ADR 0002](decisions/0002-licensing.md) |
| 2026-11-15 | Publish the interim pilot record | #80 |
| 2026-11-15 | Enable private vulnerability reporting, Dependabot security updates and a main-branch ruleset | #80, [DEVELOPMENT.md](DEVELOPMENT.md) |
| 2026-11-16 | Fix the `full_tool` image by installing the pinned PostgreSQL from a dated Debian snapshot | #84 |
| 2026-11-16 | Close the pilot as reported. The remaining 27 trials will not run | #84, [RESULTS.md](RESULTS.md) |

No spending is approved. The $15 cap covered the pilot, which is closed.

## Next bounded work

1. Reconcile the interrupted pilot attempt in the ledger, once the owner has confirmed the exact change (open item 1).
2. Reconcile settled costs against the provider bill (open item 2).
3. Clean up the worker after the ledger is reconciled (open item 3).
4. Review the Dependabot PRs and alerts (open items 6 and 7).
5. Only then consider the next experiment. Do not start M5 search on a task set that shows no difference between conditions.

Do not manufacture accepted results from the offline evidence APIs, and do not treat a saved plan, binding or cost reservation as authorization to run a trial.

## Remaining gates and limitations

- **No automated recovery.** No recovery engine, general dispatcher, protected final evaluator, demonstrated improvement or GEPA search exists. The calibration and pilot drivers are single-purpose scripts. The ledger's admission, restore fence and request reservations are local process-level guarantees.
- **Residual isolation gaps.** On ordinary hosts the audit reports `agent_can_write_verifier_log_directory`, `verifier_storage_unbounded` and `trial_storage_unbounded`. The dedicated worker removes the third. The two verifier gaps remain and were accepted for the synthetic public scope only. Containers share the worker's kernel.
- **Public fixtures.** The tasks and the verifier are public. They are not a protected holdout.
- **The signer is a bridge.** Reports are signed by a short-lived controller-side process after the Harbor nonce authenticates the replay evidence, not inside the verifier's container.
- **No release.** No package is published and no version is tagged.

Green CI and merged code are not owner acceptance or evidence of product efficacy.

## Handoff maintenance

Use [HANDOFF_TEMPLATE.md](HANDOFF_TEMPLATE.md), claim bounded work in a live issue and recheck main and open PRs before editing. Archive superseded observations with their exact revision, and keep this page focused on current capabilities and next work.
