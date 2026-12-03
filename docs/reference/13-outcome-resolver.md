# Outcome resolution and reusable methods

Design amendment: 2026-12-03. Status: required target behavior; general resolver and worker integration is not implemented by the portable 0.3.2 gateway. This document changes the product direction and future acceptance, not the current wire schema.

## 1. Product rule

A caller asks for an outcome. A resolver between the caller and the knowledge and capability sources owns retrieval, compatibility decisions and the decision to dispatch a specialist. "Code A" is a working name for this principle within Custodium, not a new product or permission authority.

Search approved methods before generating another plan. Reuse a suitable parameterized program with fresh inputs and current rights. Free-form interpretation, new content or method development may need a model; known typed execution need not.

The caller does not select a model as a required fallback step and does not execute unreviewed generated code. Worker-generated code remains a candidate until admitted. Successful execution alone does not approve future reuse.

## 2. What the resolver can resolve

| Object | Authority | Usability condition |
| --- | --- | --- |
| Data or an existing document | Its source service | Caller may read it; provenance, freshness and output constraints match |
| Role, skill or blueprint | Talomnia or a conforming knowledge provider | Published revision, applicability, evidence and permitted use match |
| Operation contract | Capability registry and producer | Current admitted target binding, schema, effects and rights match |
| Parameterized program | Program registry | Approved immutable source/manifest, dependency closure and current rights match |
| Specialist or research work | Existing worker/task authorities | Explicit delegated scope, budget, durable identity and output rules |

Scrutator supplies derived retrieval projections. Exact identifiers, typed constraints, lexical/vector/graph search and reranking are selection aids, not authorities. Current source records decide eligibility. A nearest neighbor is not proof that two tasks mean the same thing.

A blueprint describes work. An executable binding names the program that performs a checked part of it. Link them by immutable revision and evidence; do not execute prose as if it were code.

## 3. Route decisions

These are design decisions, not new values silently added to the existing DiscoveryResult or execute enums.

| Situation | Required behavior |
| --- | --- |
| Ready authorized compatible result or program | Return or execute it through current admission and result-release checks |
| Required arguments or intent are unclear | Ask for the missing information; preserve ambiguity rather than guessing effects |
| Method exists; fresh data or content must be produced | Dispatch an authorized bounded specialist if the mandate permits it |
| Operation exists; no reusable program covers the requested composition | Arrange separate candidate development and admission; do not ask the requester to run generated source |
| The method or registered operation itself is missing | Link or create method research through the native task authority; require producer/registry admission before effects |
| Rights or personal binding are missing | Return the applicable safe denial and curator route; do not reinterpret denial as a knowledge gap |
| Dependency or contract is stale | Re-resolve a compatible admitted version or stop; do not reuse by similarity |
| Provider unavailable or prior effect uncertain | Preserve unavailable/unknown state and use the existing recovery rules |

Hidden and nonexistent objects remain indistinguishable where disclosure policy requires it. A visible forbidden capability may return a safe reason; metadata visibility is not execution permission. No-match is scoped to the authorized corpus and is not proof of global absence.

A specialist cannot solve denial by choosing a broader credential, another project, another provider or a more privileged identity. Research under a maintainer's own mandate is a separate authorized task, not an escalation inherited from the caller.

## 4. One logical request, immediate or pending

The logical request retains stable identity, intent, scope and lineage whether its result is immediate or requires work. Design information includes a typed outcome/contract reference, validated parameters, output requirements, resource/freshness limits, deadline and budget ceilings. Verified caller/tenant/environment and effective authority are established by the server, never trusted from arbitrary request fields.

A pending result supplies a scoped continuation reference, progress and a safe reason such as awaiting data, clarification, review or recovery. It does not require a connection or model turn to stay open. Bounded wait, later status, cancellation and durable continuation are adapter responsibilities.

Separate three facts:

- request progress: queued, running, waiting or finished;
- effect certainty: not dispatched, confirmed or unknown according to the target contract;
- result release: currently allowed or withheld.

Those conceptual states require a versioned mapping before implementation. They do not change 0.3.2 invocation states by documentation alone. A completed worker result can remain withheld after access revocation. Cancellation stops subsequent work where possible and does not roll back an already applied effect.

Resume rechecks current caller identity, delegation, rights, contracts, budgets and release conditions. It cannot approve its own candidate or enlarge the original mandate.

## 5. Duplicate work and recovery

Reserve logical requests and child work durably before dispatch. Stable child/step identities and atomic reservation or an outbox prevent repeated submissions from starting several specialists or creating duplicate research tasks. Recovery reconciles an uncertain child/task creation before issuing another one.

The idempotency domain includes verified scope and the intended business action. Changed intent under the same key is a conflict. A new reporting period is a new action using the same program. Keep the original invocation, target binding, arguments and idempotency key when reconciling uncertain effects.

A timeout after possible mutation is UNKNOWN until authoritative reconciliation. Retrying delivery of a receipt must not repeat the business action. No generic exactly-once claim is made without a target guarantee.

## 6. Delegation and program promotion

The worker receives only permitted task context, capabilities, sinks, deadlines and an aggregate resource/model budget. Preserve both the initiating subject and delegated actor in private audit. Worker retries and descendants consume the same declared budget and remain attributable to the parent episode.

Candidate development produces source, typed parameters, output/effect contracts, dependencies, provenance, counterexamples and applicability limits. Promotion requires the designated owner's applicable review/admission controls, a qualified runtime, immutable source and manifest, and bounded test evidence. Source registration and permission to run are separate decisions.

Programs must parameterize legitimate variation such as project, reporting interval, resource handle and output options. Do not create a source file for every date, recipient or folder. Validate constraints; do not accept arbitrary URLs, credentials, unrestricted queries or undeclared dependencies as "parameters".

Reusable source can be shared across compatible projects. Each deployment still establishes its own admitted binding, caller rights and data-release constraints. A source digest is not an account grant.

Retire or quarantine incompatible revisions, preserving provenance, referenced source and reconciliation history. TTL is an eligibility/retention policy, not a substitute for current authorization. Invalidation follows actual dependencies and target bindings; unrelated programs remain usable.

## 7. Weekly-report example

A checked program receives a project reference, reporting interval and permitted destination folder. It fetches current authorized data, formats or selects the report, and writes through a registered storage operation. The next week changes parameters and data, not necessarily source.

If a destination grant was revoked, the write is refused. If the source schema or business meaning changed, compatibility must be re-established. If an analytical narrative is requested, a scoped worker may use a model and that invocation counts in the episode. If an existing report is merely copied, retrieval and guarded file operations may suffice.

A file-upload receipt should include the target's safe file/version reference and verification outcome. If upload might have succeeded before a timeout, reconcile the original action; do not upload another copy blindly. MAIL-01 remains the first integration pilot; the Drive report workflow follows the storage/effect readiness in the roadmap.

## 8. Three MCP methods and compatibility

The exposed tool surface remains exactly:

- `custodium.search` for authorized candidate discovery;
- `custodium.describe` for selected contract sections;
- `custodium.execute` for governed invocation and lifecycle access.

Current 0.3.2 `run` and `reuse` execute registered programs, and `status`, `resume`, `cancel` refer to existing invocations. Typed direct calls use the strict CapabilityRequest v1 contract for operations explicitly marked `direct_call`. No arbitrary source submission or general outcome-resolver mode is added here.

Implement the resolver as an explicitly versioned registered operation/program or conforming internal port once its contract is designed and admitted. Publish input/output schemas and advertise supported revisions before clients use it. Existing v1 calls remain valid; unsupported revisions fail explicitly. Do not add a fourth tool, a hidden mode or undeclared fields to strict v1 records.

## 9. Knowledge and evidence cycle

Talomnia owns reusable role/skill/blueprint knowledge; Knowledge Contract formulates hypotheses, applicability and counterexamples; engineering checks concrete implementations on declared fixtures; Custodium supplies guarded execution evidence; results return to the knowledge and research owners. Scrutator indexes authorized projections, and Model Connector retains model/provider access.

Solving one request and learning a reusable method are distinct outputs with linked provenance and separate completion criteria. Reuse only promoted methods, not yesterday's answer by accident. Equivalent conforming providers may replace ecosystem services in another project space.

## 10. Acceptance delta

Extend existing tests and work packages with: immediate reuse; new parameters and fresh data; scoped missing-content work; missing-method research linkage; no promotion of drafts; denial before fallback; ambiguous lookalikes; grant/API/program changes; duplicate child reservation; restart/resume/cancel; unknown effects; and complete descendant model accounting.

Use the [current roadmap](15-current-roadmap.md), [measurement specification](14-evaluation-and-learning.md), existing [security](03-security-and-access.md) and [cache](04-cache-and-invalidation.md) contracts. These additions do not delay an already admitted narrow known operation until every research or worker feature exists.
