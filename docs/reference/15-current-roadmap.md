# Current roadmap: reusable methods and outcome resolution

Documentation amendment: 2026-12-04. Runtime baseline: portable gateway 0.3.2. This is a delivery map, not native task status or evidence of ecosystem completion.

## 1. Scope and what exists

Custodium is a universal, portable capability gateway. Mailbox is its first ecosystem integration path. File storage, email, database access, knowledge retrieval, model services and other projects use the same three-tool surface and guarded execution model. Equivalent adapters allow other contributors to deploy it for their own project spaces.

The development gateway provides three MCP tools, a registered project/operation/program catalog, parameterized JavaScript execution and typed invocation controls. Exact and lexical retrieval are available. General resolver-owned specialist workers, durable knowledge-gap learning, Scrutator vector/graph integration, OAuth client admission and hardened OS isolation are not established by that baseline.

The article's working label "Code A" describes the reuse principle; it creates neither another product nor a fourth MCP tool. [Outcome resolution](13-outcome-resolver.md) and [evaluation](14-evaluation-and-learning.md) amend the design while keeping implemented and proposed behavior distinct.

## 2. One roadmap, three levels

The [original delivery plan](07-delivery-plan.md) and [baseline graph](../../specifications/delivery-graph.json) retain their architectural scope. The [mailbox v1.1 amendment](11-universal-mailbox-pilot.md) changes the first pilot to include bounded send/reply and recovery.

The following **12 work packages and 18 dependency edges** are the current program-library and integration decomposition. They refine that scope; they do not replace the native task tracker, create twelve new task records, or imply twelve sequential waits. Preparation may proceed in parallel. A live-admission dependency gates real use, not writing a provider design.

| Package | Priority | Preparation dependencies | Live admission | Current work and article delta |
|---|---|---|---|---|
| EXISTING-CORE | P0 | — | — | Personal identity, current authorization, durable execution and receipts; versioned outcome-resolution seam. |
| LIB-01 | P1 | — | — | Source-only reusable-program library, parameterized packages, ownership and lifecycle metadata. |
| LIB-02 | P1 | LIB-01 | EXISTING-CORE | Immutable import, focused admission, selective invalidation, archival and provenance. |
| OBS-01 | P1 | — | EXISTING-CORE | End-to-end episode traces, model/worker usage and paired benchmark harness. |
| FILE-01 | P1 | — | EXISTING-CORE | Parameterized file list/stat/read/export with scoped resource checks. |
| MAIL-01 | P1 | — | EXISTING-CORE | Parameterized inbox list/read and message lookup; namespace and caller isolation. |
| DATA-01 | P1 | — | EXISTING-CORE | Named, parameterized database selects and bounded joins. |
| EFFECT-01 | P2 | FILE-01, MAIL-01 | EXISTING-CORE | Scoped uploads, send/reply, reconciliation and current release authority. |
| FLOW-01 | P2 | LIB-02, EFFECT-01 | EXISTING-CORE | Durable conditional workers, reusable composites, continuations and optional bounded follow-up. |
| EVOLVE-01 | P2 | OBS-01, LIB-02 | — | Evidence-based promotion, counterexamples, regression checks and lifecycle improvement. |
| KB-01 | P2 | LIB-02 | EXISTING-CORE | Authorized projections of projects, contracts, programs, skills and current data references. |
| PORT-01 | P2 | LIB-01, LIB-02 | — | Synthetic contributor fixtures and equivalent identity/search/knowledge/model/provider ports. |

The machine-readable [program-library roadmap](../../specifications/program-library-roadmap.json) records the same packages and typed edges. Package names are documentation keys, not work-item identifiers.

## 3. Immediate implementation order

1. **Close the existing core's personal-identity and authorization evidence.** Verify two distinct authorized callers, changed or revoked bindings, dependent-step checks immediately before dispatch, result release and recovery. Reuse existing narrow Mailbox integration; do not wait for a general research platform before completing it.
2. **Import the accepted source-only library and establish episode telemetry in parallel.** The [public MIT library](https://github.com/Arcanada-one/custodium-programs/tree/3d3f17bcf466a38bdac9e04613488f56f773a867) satisfies LIB-01's source-only boundary. LIB-02 now connects immutable packages to runtime admission, selective invalidation and archive recovery. Keep source publication separate from executable admission; record worker/model costs before claiming savings.
3. **Integrate bounded standard reads.** File metadata/content, message list/read and named database queries receive parameter schemas, resource policies, fresh-data tests and typed errors. Do not create a separate source file for each date, folder, recipient or caller.
4. **Extend reusable effects and outcome resolution.** Preserve the current three MCP tools. Introduce a separately versioned outcome operation or internal resolver port; do not add fields to strict CapabilityRequest v1. Use durable pending state and delegated workers only within current authority and budget. Admit checked methods before reuse.
5. **Connect knowledge and run the paired experiments.** Talomnia supplies roles/skills/blueprints; authorized search supplies derived candidate retrieval; the knowledge owner supplies hypotheses and acceptance criteria. Measure model use, correctness, latency, resources and cost across the complete declared boundary.
6. **Widen contributor and ecosystem coverage from evidence.** Publish portable examples, maintain project/operation descriptors through producer changes, promote verified programs, archive inactive versions and update claims from retained results.

These are six execution stages across twelve packages, not six confirmed releases. Stages overlap where their typed dependencies permit. The approximately 5% objective is an experimental goal, not a release guarantee.

## 4. Acceptance and integration contracts

- A producer owns stable project/operation identifiers, current input/output and effect contracts, version changes, availability and a maintained description suitable for authorized retrieval.
- A knowledge or skill owner provides provenance, intended use, constraints, success criteria and evidence status. A blueprint does not automatically authorize executable behavior.
- A program owner supplies a parameterized source package, manifest, dependency closure, relevant checks, lifecycle and migration/archival rules. No per-caller secrets or fixed production resource identifiers belong in shared source.
- The resolver returns current data or uses an admitted method when suitable. Missing content, missing method, denial, ambiguity, stale state and unavailability remain distinct. A missing method can start a linked scoped research task; it cannot authorize arbitrary generated code.
- Every dispatch and result release uses current authority. Retrieved code, an old success, an execution identifier or a worker's credentials cannot confer access.
- Telemetry includes all descendant model calls, retries, unknowns and cold development cost. Publish benchmark scope and counterexamples alongside improvements.
- Related-step hints may suggest readback or reply monitoring. They do not silently schedule a recurring task or send another message.

See [acceptance criteria](08-acceptance.md), [client qualification](12-client-compatibility.md), [outcome resolution](13-outcome-resolver.md) and [evaluation protocol](14-evaluation-and-learning.md). Add only focused checks for changed behavior; do not block a narrow pilot on unrelated future work.

## 5. Reporting and publication

Keep these states separate: design adopted, source integrated, adapter exercised, consumer migrated and production evidenced. Runtime source or a synthetic delivery smoke does not prove personal OAuth access, every collective's migration or all-project coverage.

Source-only milestone: LIB-01 is accepted at [custodium-programs 3d3f17b](https://github.com/Arcanada-one/custodium-programs/commit/3d3f17bcf466a38bdac9e04613488f56f773a867): public MIT source library, versioned package and lifecycle schemas, one parameterized example and focused closure corrections. The evidence view is 1 of 12 complete, 11 remaining. This is not native task status, runtime admission or ecosystem migration. LIB-02 integration and personal end-to-end qualification remain open.

The unchanged six execution stages are not six completed releases. The 1/12 count is a package evidence view, not a weighted percentage of effort or functional coverage.

For each accepted change record exact source, checks, applicable artifact and served revision through the deployment owner's existing process. Documentation in this repository is public; private operational identifiers, host topology, production logs and editorial notes stay in their authorized systems. Public documentation changes follow the same coordinated main publication and exact-artifact requirements where the deployment pipeline applies.

The next useful evidence is a personal, authorized, end-to-end call with a reused program and current result, followed by the corresponding revoked-rights or incompatible-contract counterexample. Broader autonomy and model-saving measurements remain NOT_MEASURED until their own experiment is run.
