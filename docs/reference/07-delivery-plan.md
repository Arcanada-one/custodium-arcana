# Dependency and delivery plan

## Version 1.1 sequence amendment

The original plan below is the baseline. Its first-read-only closure and broad external-edge timing are amended by [the universal mailbox first pilot](11-universal-mailbox-pilot.md) and [its DAG](../../specifications/mailbox-pilot-delivery-graph.json): narrow mailbox ingress and actual send/reply enter the first pilot, and recovery/event acceptance precedes any live Git bridge canary. The broad external edge and other application writes keep their later gates. Use the v1.1 graph for the mailbox pilot; this document remains the inherited baseline for all other requirements.


Status: implementation proposal, 2026-12-01. Priorities describe technical sequencing; they are not task state or evidence of completed work. The deployment owner's native task tracker remains authoritative.

## Current outcome-resolution amendment

The [current roadmap](15-current-roadmap.md) refines the baseline below into 12 existing program-library and integration packages with 18 typed dependency edges. It adds resolver-owned conditional workers, admitted parameterized methods, knowledge feedback and [whole-chain measurement](14-evaluation-and-learning.md). The [outcome contract](13-outcome-resolver.md) preserves three MCP tools and requires a versioned extension; no general worker lifecycle is claimed implemented. Native task identities and status remain with the deployment owner.

## Release objective

Deliver a small, measurable private-network vertical slice before migrating the ecosystem. Its golden path authenticates an agent, discovers an authorized operation or approved program through Scrutator, executes through the capability boundary, resolves a credential inside a trusted adapter and returns a redacted receipt. Repeating a compatible request reuses the program without a generative or classification call. Updating one operation invalidates every dependent program and leaves unrelated programs available.

Do not make this slice depend on completing every planned feature of every supporting product. Narrow producer contracts and independently tested adapters can be delivered first. A mock proves an interface; the pilot must also obtain actual producer receipts before claiming integration.

## Work packages

| Package | Priority | Main output | Dependencies | Exit evidence |
|---|---|---|---|---|
| `foundation` | P0 | Source inventory, threat model, ownership, contracts and deployment profile | None | Reviewed contracts; public/private boundary; no conflicting authority |
| `identity-policy` | P0 | Auth integration, caller context, delegation, revocation, operation and response checks | foundation | Wrong audience, revoked identity, scope escalation and tenant-crossing refusals |
| `registry` | P0 | Stable operation IDs, schemas, semantic revisions, environment binding, adapter references and epochs | foundation | Version lifecycle and compatibility checks; signed or authenticated publication |
| `private-transport` | P0 | Private ingress, workload routes, bounded trusted support calls, isolated provider egress | foundation | Internal public-route fallback and arbitrary egress denied |
| `secret-broker` | P0 | Opaque leases, existing provider adapters, rotation and redaction | identity-policy, private-transport | Canary credentials never reach agent, sandbox, model or ordinary logs |
| `execution` | P0 | CapabilityExecutor integration, isolation, durable effects journal and per-call policy | identity-policy, registry, private-transport, secret-broker | Nested-call, resource-limit, retry, UNKNOWN and restart tests |
| `program-lifecycle` | P0 | Immutable manifests, exact compatibility, dependency closure, epochs, tombstones and outbox | registry, execution | Targeted invalidation, missed-event and concurrent-release tests |
| `scrutator-retrieval` | P0 | Authorized operation/program projections, hybrid retrieval, constrained graph expansion and current-version validation | identity-policy, registry, program-lifecycle | Program-reuse golden path with no generative or classifier calls; isolation tests |
| `mcp-sdk` | P0 | Search/describe/execute MCP tools, typed service client and versioned outcome-resolution extension | execution, scrutator-retrieval | Same authorization and results through all surfaces |
| `read-pilot` | P0 | Two independent read capabilities and approved reusable programs | mcp-sdk, program-lifecycle | End-to-end effect/readback, revocation, API-change isolation and latency evidence |
| `jev-fallback` | P1 | Registered Model Connector templates, candidate-set binding and calibrated optional fallback | scrutator-retrieval, identity-policy | Shadow evaluation, preserved intention, budget and privacy gates before enforcement |
| `write-pilot` | P1 | Reversible effects, durable approval when required, idempotency and reconciliation | read-pilot | Crash after target acceptance does not duplicate an effect; invalid resume refused |
| `operations` | P1 | Replication, recovery epochs, capacity, dashboards, backup and rollback | read-pilot, write-pilot | Load, restore, failover and dependency-outage drills |
| `ecosystem-migration` | P1 | Inventory-based adapters and progressive enforcement | operations | Each applicable call site has admitted route evidence; remaining exceptions have owners and expiry |
| `external-edge` | P2 | Optional external MCP resource server and separately bounded principals | operations, identity-policy | OAuth/audience, ingress, rate-limit, origin and tenant isolation evidence |
| `release` | P1 | Open-source release, documentation, accurate project card and conformance bundle | ecosystem-migration | Exact artifact and published scope verified; unsupported profiles remain explicit |

The optional Jev and external-edge branches do not block the first retrieval-only private pilot. Provider choices and runtime language are fixed through focused architecture decisions before implementation of the relevant package.

## Dependency graph

```mermaid
flowchart TD
    F["Foundation and contracts"] --> I["Identity and policy"]
    F --> R["Operation registry"]
    F --> N["Private transport"]
    I --> S["Credential broker"]
    N --> S
    I --> E["Guarded execution"]
    R --> E
    N --> E
    S --> E
    E --> P["Program lifecycle"]
    R --> P
    P --> Q["Scrutator retrieval"]
    I --> Q
    R --> Q
    Q --> M["MCP and typed client"]
    E --> M
    M --> V["Read pilot"]
    P --> V
    Q --> J["Optional Jev fallback"]
    I --> J
    V --> W["Write pilot"]
    V --> O["Operations and recovery"]
    W --> O
    O --> G["Ecosystem migration"]
    O --> X["Optional external edge"]
    I --> X
    G --> Z["Verified release"]
```

The same graph is available in [delivery-graph.json](../../specifications/delivery-graph.json). A dependency edge describes required producer behavior, not a permission grant or an automatically completed task.

## Migration waves

**Foundation and read-only pilot.** Use private identity, registry and search adapters; choose two bounded read operations with synthetic test data before using ordinary tenant data. Separate infrastructure support capabilities from user-discoverable operations so Auth, Scrutator and Model Connector do not recursively rediscover themselves.

**Agent-facing tools.** Integrate the agent runtime and assistants with search/describe/execute. Keep the current local MCP restrictions until the new gateway has its own admitted transport. Measure descriptor tokens, completed requests, denied requests, cost and latency against the existing flow.

**Reversible application writes.** Add Muneral, storage, support and similar business actions only after idempotency and reconciliation are verified. A task or database mutation is not accepted solely because an HTTP call succeeded. Preserve native state machines and data ownership.

**Higher-risk and external effects.** Add publishing, billing, deployment, credentials administration and other irreversible effects with their existing substantive grants, approvals and independent acceptance. Routing through Custodium must not dilute those controls. A code cache hit is never publishing, payment or deployment permission.

**Remaining projects and optional external clients.** Classify every inventory entry as runtime API, static frontend, library, research, infrastructure or archived. Migrate applicable backend calls. Do not fabricate an API for a static or research-only project. External principals get a separate allowlist and cannot inherit internal mesh privileges.

## Cutover and rollback

Each adapter has an owner, current producer revision, compatibility contract, observed call sites, risk/data classification and release evidence. Start with observation, compare semantics, canary an explicitly scoped client, then enforce the route. Never shadow a write by executing it twice.

After admission, target-side authentication and network policy reject direct legacy calls. A client SDK convention alone does not enforce a mandatory route. Existing unconverted flows continue only under an explicit migration exception with an expiry and owner; migration does not silently disconnect production before the replacement is ready.

Rollback restores the prior **admitted** gateway/adapter release. It does not bypass authorization or reopen an untrusted direct route. Cache, contract and revocation epochs are monotonic across rollback; an old deployment must not reactivate stale programs or credentials. Unknown effects are reconciled in the target system before any retry.

## Autonomy plan

The first scoped target is **L2: bounded atomic execution** for admitted private read operations, followed by separately assessed reversible writes. `demonstrated_level` is `NOT_MEASURED`; `authorized_level_cap` and per-action `effective_level` are not granted by this plan. The initial assessment must include independently accepted representative tasks, isolation, hard budgets, stop/revoke and negative cases. A later multi-step orchestration target requires separate recovery and checkpoint evidence; Code Mode syntax alone is not autonomy.

## Estimate policy

Do not attach a delivery date until owners have measured producer gaps, runner capacity, isolation overhead and the two-service pilot. Estimate packages separately after the foundation inventory. Record assumptions and revise estimates from actual work; planned ordering is fixed here, elapsed time is not asserted.
