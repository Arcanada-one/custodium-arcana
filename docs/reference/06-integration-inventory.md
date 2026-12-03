# Ecosystem integration inventory

Status: design baseline, 1 December 2026. This document defines coverage and migration obligations; it does not claim that any Custodium runtime or integration has been deployed.

## Scope and denominator

The audit found **17 project records** in the managed-space registry, **51 records** in the [public ecosystem catalogue](https://arcanada.ai/en/ecosystem), and **92 repositories** accessible in the ecosystem organization. These are different, overlapping populations: a product can own several repositories, a library may expose no API, and a planned product may have no running service. Do not add the counts together or report migration coverage against whichever denominator is smallest. The snapshot predates creation of this Custodium repository.

The engineering owner must reconcile registry entries, public products, repositories, deployed services, scheduled workers and actual caller-to-target API edges. Every item receives an applicability disposition and owner. The machine-readable baseline is [ecosystem-coverage.json](../../specifications/ecosystem-coverage.json). It includes public product names and aggregate repository classifications. Private repository mappings, host names, network addresses, credentials and task identifiers belong in the private operating records.

**Coverage is complete only when every active in-scope API edge has a governed route or an explicit, bounded infrastructure exception.** A list of repositories is not that evidence. The scope includes API calls initiated by agents, scheduled jobs, service accounts and inter-project business workflows. Existing task, policy, identity, publication and deployment ownership remains in force.

## Retrieval comes before model calls

The common client first requests authorized discovery. Custodium obtains method and reusable-program candidates through Scrutator's existing hybrid retrieval, which combines dense vectors, sparse lexical vectors and PostgreSQL full-text search, with exact identifiers and deterministic filters where possible. These are retrieval components; this specification does not assume an existing caller-selectable lexical/vector/graph mode API. A unique suitable, current and authorized match is reused without a Jev or generative-model call. Jev is an optional ambiguity fallback through Model Connector. If no suitable admitted method covers the outcome, the proposed resolver links an authorized research/development worker, returns a bounded pending reference and admits the resulting parameterized method before reuse. Current authorization remains mandatory. Missing content, denial and unavailable retrieval are not automatically missing-code tasks. See [outcome resolution](13-outcome-resolver.md) and [the current roadmap](15-current-roadmap.md).

Scrutator remains a rebuildable retrieval projection. The capability authority owns eligible methods and revisions; the program/artifact authority owns admitted code and dependencies; Auth owns identity and access. An index hit, a similarity score or a classifier answer cannot grant permission or make stale code executable. Graph expansion is constrained to authorized edges and independently verified dependencies; it is not a substitute for current authority checks.

## Migration classes

| Class | Obligation |
|---|---|
| Runtime service | Publish versioned operation descriptors, trusted adapter bindings, effect profiles and authorization constraints. Migrate caller-to-target traffic through the governed private route. |
| Agent or worker | Use the shared discovery/execution client. Keep provider credentials out of agent context and generated code. |
| Library, framework or local client | Reuse shared SDK/contracts for remote operations. A library or local-only tool does not require an artificial always-on MCP server. |
| Static website | Keep reading and static delivery independent of a code execution runtime. Build, publication or administrative API automation follows the common policy. |
| Research or knowledge repository | Keep source and evidence ownership. Use governed adapters for experiments, ingestion, publication and other remote effects. |
| Infrastructure | Use fixed-function, separately authorized adapters. Bootstrap, identity verification, audit delivery and recovery must not depend on recursive model calls. |
| Archive or fixture | Record why no current runtime integration applies. Any reactivation requires fresh onboarding. |
| Unknown | Keep the item visible and assign an owner to classify it; unknown does not count as migrated or exempt. |

## Foundation boundaries

| Component | Integration requirement |
|---|---|
| Auth Arcana | Reuse identity, scope, resource and revocation contracts. Custodium does not create a competing user, JWT, OAuth or API-key authority. |
| Capability authority | Reuse revisioned, tenant-bound method selection; preserve one authoritative operation identity and schema revision. |
| Scrutator | Index sanitized method and program projections, return bounded candidates and provenance, and remove withdrawn projections. It grants no authorization. |
| Arcanada Agent System | Preserve the existing capability execution boundary for every nested call. A new network gateway must not be described as the existing loopback MCP server. |
| Model Connector | Retain provider routing, budgets and metering. Add any method-router decision templates through its typed contract and measured admission path. |
| Secret providers | Use opaque bindings and trusted executor access. Provider credentials never enter prompts, searchable descriptors, generated programs or ordinary results. |
| Shared Component Library and Output Guard | Reuse typed clients and validators. Output repair cannot invent permission, success or missing effect evidence. |
| Muneral | Retain task identity, state, attempts and retry authority. Roadmap waves here are design dependencies, not a second task tracker. |
| Knowledge and context services | Retain knowledge admission, source/provenance and compiler boundaries; discovery is not knowledge truth. |
| Fleet, deployment and publication owners | Retain their permissions, review and delivery gates. Common execution transport does not confer administrative authority. |

## Proposed migration waves

| Wave | Scope | Exit evidence |
|---|---|---|
| W0 | Identity/policy, capability registry, Scrutator projections, program store, trusted executor, secrets, durable audit and private route | Negative identity/tenant/audience tests; no secret disclosure; no ungoverned callback; index and authority separation; deterministic recovery. |
| W1 | Read-only pilots: task reads, search, catalogue/status, agent client integration | Actual target readback, bounded output, authorized discovery, no model call on unique reusable match, explicit degraded retrieval behavior. |
| W2 | Bounded internal writes, knowledge/conversion jobs, support, reusable programs and API-change invalidation | Idempotency and schema checks; stale program denied; exact affected dependency set invalidated; unrelated projects remain reusable. |
| W3 | External publication, mail sending, financial mutations, privileged operations and fleet control | Existing effect permissions preserved; durable receipts, reconciliation and UNKNOWN handling; target-specific rollback and independent verification. |
| W4 | Remaining legacy consumers, streaming/local adapters, planned products when implemented and external MCP admission | Reconciled scope with no unexplained bypass; per-owner migration evidence; external principals cannot enumerate or invoke private operations. |

The wave is a default ordering, not permission to activate every listed product at once. A read-only slice of a W3 product may be admitted earlier. A service that is only planned joins when its real contract exists. Other managed spaces adopt the protocol through their own owners and policy; Arcanada adoption does not silently grant cross-space access.

## Public product coverage

All 51 records below were present in the published ecosystem catalogue. Their names identify intended integration scope; this audit did not verify their complete method inventory or production status. The descriptions below are Custodium integration requirements.

| Product | Class | Initial wave | Required integration |
|---|---|---|---|
| Knowledge Contract Arcana | knowledge product | W2 | Package metadata, access-checked retrieval and knowledge ingestion; retain the knowledge owner's admission rules. |
| Canon Arcana | governance source | W4 | Versioned policy source and package publication; compiled policy remains independently admitted. |
| Doclab Arcana | local stand | W4 | Bounded job submission, status and artifact handles through an approved local adapter; preserve local processing placement. |
| Prime Agent | agent consumer | W2 | Knowledge-collection requests and evidence intake through the shared client. |
| Verdicus | runtime product | W2 | Translation and analysis requests through registered model and document operations. |
| Auth Arcana | foundation authority | W0 | Identity, audience, scopes, membership and revocation; use fixed trusted bootstrap clients. |
| Transcribator | runtime product | W2 | Transcription job lifecycle and authorized media handles; preserve stream and job semantics. |
| Arcanada Ops Bot | operations service | W3 | Read status first; commands and incident actions keep their existing effect policy. |
| Datarim | library framework | W4 | Its API-using adapters consume the shared client; no requirement to turn a framework into a network service. |
| Disk Arcana | runtime product | W3 | Authorize file operations and transfer handles; keep large data out of model context. |
| Muneral | task authority | W1 | Pilot task reads, then bounded writes in W2; task lifecycle authority stays with Muneral. |
| Arcanada Support Center | runtime product | W2 | Access-checked ticket search, updates and engineering handoffs. |
| Agent Dreamer | agent consumer | W2 | Search and approved organization of knowledge; reusable programs retain source dependencies. |
| Email Agent | agent consumer | W3 | Read and classification separately from send/archive/delete effects. |
| Scrutator | retrieval projection | W0 | First retrieval stage for both method descriptors and approved reusable programs; no authorization authority. |
| Long Term Memory | knowledge product | W2 | Scoped recall and ingestion; no implicit use of generative LTM reranking for tool discovery. |
| Model Connector | foundation authority | W0 | Model/provider routing and metering; Jev ambiguity fallback uses its admitted typed decision surface. |
| Arcanada Assistant | agent consumer | W1 | Thin discovery/execute client; no provider credentials in prompts or tool code. |
| Arcanada Status | public status surface | W1 | Sanitized read-only status adapter; infrastructure changes are separate operations. |
| Arcanada Agent System | agent runtime | W1 | Reuse the capability execution boundary; bind every nested operation to its authorization and receipt. |
| Adsessor | runtime product | W4 | Meeting and live-assistance operations when admitted; consent and media scope remain enforced. |
| Legal Arcana | runtime product | W4 | Versioned policy retrieval and consent operations when admitted; search results do not authorize effects. |
| Cubrim | research and runtime | W4 | Bounded compression/experiment jobs and artifact handles; benchmark claims need their own evidence. |
| Arcanada Ecosystem | portfolio | W0 | Own the scope reconciliation and rollout policy; the catalogue is not a runtime service. |
| Billing Arcana | high impact product | W3 | Usage/account reads before financial mutations; require idempotency and reconciliation. |
| Conversion Arcana | runtime product | W2 | Bounded conversion jobs with schema-checked inputs and artifact references. |
| Overlook | observability surface | W4 | Read-only incident/status views when available; separate control actions. |
| Consilium | agent consumer | W2 | Model orchestration and evidence retrieval through the common client and budgets. |
| Voice Agent | agent consumer | W4 | Speech and commands through approved model/media operations when available. |
| Argana AI | agent consumer | W2 | Personal-assistant requests with end-user and agent identities preserved. |
| Publisher | high impact product | W3 | Retain the existing publication authority and destination rules; Code Mode cannot bypass them. |
| Managed Project Spaces | configuration source | W0 | Resolve private routes from the existing configuration authority; never put infrastructure values in public manifests. |
| Shared Component Library | library framework | W0 | Reusable typed clients, validators and policy adapters; avoid copying them into every project. |
| Control Arcana | operator surface | W3 | Show the same request, effect and policy state; administrator UI does not bypass server authorization. |
| Wiki Arcana | knowledge product | W2 | Namespace-aware search, ingestion and graph traversal within admitted operations. |
| Talomnia | runtime product | W3 | Customer/worker identities, scoped work requests and evidence; preserve tenant and business boundaries. |
| Coworker | agent consumer | W1 | Delegated tool requests use the shared execution client and task-bound budgets. |
| Arcanada LLM Proxy | compatibility adapter | W2 | Preserve compatibility and streaming while routing provider operations through admitted internal adapters. |
| Output Guard | library framework | W0 | Reuse structured-output validation; repair never changes authorization or invents a successful effect. |
| Arcanada Dev Agent | agent consumer | W1 | Use discovery and execution clients; disable ungoverned direct provider access after canary migration. |
| Fleet Watcher | observability service | W3 | Read-only health first; reversible control actions require explicit effect profiles. |
| Observability Stack | observability service | W1 | Ingest sanitized receipts and expose authorized queries; keep telemetry transport independent of LLM orchestration. |
| Infra Watchdog | observability service | W3 | Constrained scans/status; network and repair actions require separately admitted adapters. |
| Conversation to Markdown | local client | W4 | No runtime dependency for local export; any future remote operation uses the common adapter. |
| Orchestrator | planned concept | W4 | Apply the policy to future integrations; do not create a duplicate runtime under this catalogue concept. |
| AI Agents Catalog | planned surface | W4 | Public catalogue content may be read without private capability enumeration; future actions use the shared boundary. |
| Academy | planned surface | W4 | Static learning content needs no MCP server; future remote effects follow the common policy. |
| Store | planned surface | W4 | Future marketplace operations retain payment, entitlement and publication boundaries. |
| Community | planned surface | W4 | Future moderation/member actions use Auth identities and bounded effect profiles. |
| Collective 2.0 | coordination service | W2 | Mailbox reads and scoped writes through an adapter; delivery never grants permission. |
| Combateka | runtime product | W4 | Game/tournament operations when admitted; respect per-user and service permissions. |

## Repository reconciliation

These preliminary purpose groups cover the 92 accessible repositories without exposing private repository names. An owner must validate each classification against the live service and consumer inventory.

| Purpose group | Repositories |
|---|---:|
| runtime foundations | 10 |
| runtime products or candidates | 20 |
| agent workers or orchestrators | 7 |
| observability infrastructure | 5 |
| libraries build tools and clients | 9 |
| websites and frontends | 18 |
| knowledge research and governance | 19 |
| archives and test fixtures | 3 |
| owner classification required | 1 |
| **Total** | **92** |

The remaining owner-classification item is visible in the private reconciliation record. Archives and test fixtures are included in the denominator with an explicit non-runtime disposition, not silently removed. The public product list and repository groups overlap and must not be combined into a single count.

## Required onboarding record

Each service's private onboarding record must bind a stable logical identifier and accountable owner to its environment, versioned operation manifest, input/output schema digests, effect profile, allowed subjects and resource scopes, issuer/audience, private route reference, opaque credential binding, idempotency/reconciliation behavior, artifact dependency namespace and API-change event producer. Record actual consumer versions, canary result and rollback evidence. An environment or route reference is resolved server-side; the caller cannot replace it with an arbitrary destination.

For each operation, distinguish discovery, describe, execute and result-read permissions. A caller may be permitted to know that an operation exists but not invoke it, or to invoke a bounded operation without seeing its provider configuration. Replay and cached-result access require fresh authorization and the original tenant/resource binding.

## Completion rule

An operation is migrated only after all of the following are observed:

1. The released consumer uses the governed private route with its own authenticated workload identity.
2. Every nested effect is schema-checked, authorized, budgeted and correlated to an audit receipt.
3. The target confirms the result, or the run remains explicitly UNKNOWN pending reconciliation.
4. Direct API bypass is denied for that consumer; an exception is scoped, owned and expiring.
5. API revision changes reject affected cached programs before reuse while unrelated programs remain valid.
6. Retrieval never exposes unauthorized method or program bodies, and an index outage does not weaken authorization.
7. The owner can roll back the consumer migration without widening credentials or losing effect history.

The implementation must report separately: inventory completeness, adapters implemented, consumers migrated, bypasses closed, and production evidence. A document, passing fixture or repository registration cannot be substituted for live adoption.

## Public implementation references

- [Arcanada ecosystem catalogue](https://arcanada.ai/en/ecosystem).
- [Scrutator API route inventory](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/documentation/reference/api.md).
- [Scrutator hybrid retrieval implementation](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/search/searcher.py).
- [Arcanada capability execution boundary](https://github.com/Arcanada-one/arcana-agent-system/blob/6df7a605e608c68e031e5d11323b29e70058c4bf/docs/explanation/capability-execution-boundary.md).
- [Existing Arcanada MCP transport boundary](https://github.com/Arcanada-one/arcana-agent-system/blob/6df7a605e608c68e031e5d11323b29e70058c4bf/docs/reference/mcp-server.md).
- [Model Connector native Jev contract and current shadow restriction](https://github.com/Arcanada-one/model-connector/blob/d2d2e80430e121286fd3d7f6a517f29b63645bb1/documentation/reference/jev-decisions.md).

