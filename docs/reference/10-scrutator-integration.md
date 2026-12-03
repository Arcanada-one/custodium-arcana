# Scrutator integration: authorized retrieval of methods and programs

**Status:** implementation contract, 1 December 2026. This document proposes changes; it does not claim that Custodium projections, routes or consumers are deployed. The observed baseline is public Scrutator commit `9e9df91e7241ffb7710100de3df33fd863d49f1e`.

## 1. Outcome and ownership

Custodium searches both operation contracts and approved reusable programs. Exact resolution or a uniquely suitable current match requires no Jev or generative-model call. Ambiguity may use the bounded optional classifier described in [Classification](05-classification.md). If a suitable admitted method is absent, the proposed outcome resolver links scoped research/development and candidate admission. The caller receives the same logical pending/result interface rather than executing unreviewed source.

The capability authority owns operation identity, contract revisions and eligibility. The program registry owns source, manifests, approvals and dependency closure. Auth owns identity and access. Scrutator owns a rebuildable search projection; its scores, graph edges and document contents confer no authority. [Cache and invalidation](04-cache-and-invalidation.md) governs reuse and execution freshness.

## 2. What exists, and what must change

The following statements describe inspected source, not live availability. Recheck them against the implementation revision before integration.

| Observed baseline | Custodium requirement |
|---|---|
| `POST /v1/search` combines dense vectors, sparse lexical vectors and PostgreSQL full-text search using reciprocal rank fusion. Sparse failure falls back to dense plus full-text search. | Reuse this retrieval machinery over admitted projections. Expose degraded mode and model/index revision in evidence. |
| The `source_type` branch uses a separate filtered dense/full-text path. | Do not assume it also uses sparse retrieval or the ordinary optional reranker. Measure each admitted path. |
| Optional ColBERT MaxSim reranking is non-generative and disabled by default in the inspected searcher. | Enable only after evaluation and data-release checks; never silently substitute generative LTM reranking. |
| `SearchRequest` includes `query`, `namespace`, `project`, `source_type`, `limit`, `min_score`, `include_content`, `group_by` and `maturity`; limit is capped at 50. | New epoch, candidate-set and operation/program predicates require a versioned adapter contract. They are not existing request fields. |
| The ordinary searcher accepts `project` but does not pass it into its ranking queries. | A caller-provided project is neither an effective security predicate nor evidence of isolation. |
| Namespace grants restrict reads. The private-generation path supplies a server-derived eligible relation before ranking and checks current disclosure before reranking and response. | Reuse the enforcement pattern, with a new capability/program eligibility contract; do not relabel a knowledge-generation lease. |
| `POST /v1/fetch` accepts opaque document/source/chunk IDs. Index and delete routes also exist. | Use narrow producer/read adapters. Opaque ID possession does not authorize a read. |
| `/v1/edges` routes and an LTM entity graph exist separately. The private `/v1/kc/read/graph` route explicitly refuses graph operations. | No generic `mode=graph` capability-discovery endpoint is established. Bounded capability graph expansion is new integration work. |
| Existing capability projection accepts a closed PostgreSQL-origin role/task/capability record and marks it non-authorizing. | Extend through a new versioned contract; do not append arbitrary program metadata to its closed request. |

The source references below substantiate these limits. An existing graph-provenance proposal is explicitly unactivated; documentation of metadata passthrough is not evidence of an indexed graph.

## 3. Proposed projection contracts

`CatalogDocument/v1` and `ProgramDocument/v1` below are **new adapter records**, not current Scrutator DTOs. Define closed schemas before implementation; reject unknown fields, malformed digests and ambiguous identifiers. Use canonical serialization for digests.

Both records carry these allowlisted fields:

| Field group | Required fields and semantics |
|---|---|
| Identity | `document_kind`, `document_id`, `document_revision`; stable logical identity plus monotonic revision. |
| Isolation | `tenant_binding`, `environment`, `security_partition`, `audience_class`, `disclosure_policy_ref`; derived from admitted authority, never an arbitrary caller namespace. |
| Search text | `display_name`, `purpose`, `sanitized_summary`, `project_ids`, bounded `tags` and `aliases`; no raw request or response examples. |
| Provenance | `source_authority`, `authority_record_ref`, `source_revision`, `source_digest`, `projection_digest`, `projector_revision`, `created_at`, `updated_at`. |
| Projection lifecycle | `active`, `tombstone_revision` when deleted, `index_generation`, `embedding_revision`, `taxonomy_revision`; index state does not establish execution eligibility. |

References are opaque logical references, not credentials, filesystem paths, private URLs or unsigned instructions to fetch an arbitrary destination. A partition expresses an admitted disclosure boundary, not an automatically valid per-user permission.

A `CatalogDocument` additionally contains `project_id`, `service_id`, `operation_id`, `operation_version`, `schema_digest`, `semantic_revision`, `adapter_digest`, `project_epoch`, `operation_epoch`, `input_schema_ref`, `output_schema_ref`, `effect_class`, `risk_class`, `network_class`, `idempotency_class` and `contract_state`. Schema summaries contain approved parameter names, types and constraints, without sensitive defaults. Exact schema bodies remain authority-controlled.

A `ProgramDocument` additionally contains `program_id`, `program_revision`, `code_digest`, `manifest_digest`, `dependency_closure_digest`, `runtime_digest`, `sdk_digest`, `approval_ref`, `program_state`, `expires_at`, `parameter_schema_ref`, `result_schema_ref`, `reuse_class` and `dependency_refs`. Dependency references bind each operation's identity, version, schema/semantic/adapter digests and project/operation epochs; subprogram references bind exact manifest revisions. Large closures may use a bounded summary plus an authoritative closure reference and digest.

Only approved, unexpired program metadata is eligible for normal discovery. Approval is rechecked at use; the projection's copied state is insufficient. An unchanged code digest does not rescue a changed dependency.

Do not index executable source, credentials, credential bindings, user payloads, results or production literals by default. Program search uses sanitized intent, typed parameters and dependency metadata. Embedding requests are data disclosure and follow the same classification/residency policy. Store embedding model and preprocessing revisions; changing vector dimensions or model semantics requires a new index generation.

## 4. Search, release and reuse protocol

The proposed gateway routes `POST /v1/discovery/search` and `POST /v1/discovery/describe` are specified in [Technical specification](01-technical-specification.md). They are Custodium targets, not claims about Scrutator's current API.

The internal `AuthorizedProjectionSearch/v1` adapter accepts a server-established authorization context, intent, bounded project/purpose constraints, desired document kinds and limit. Its context binds tenant, environment, audience, disclosure-scope digest, policy revision, authority snapshot, eligible partition/record set and expiry. The client cannot supply or sign its own eligibility. The adapter returns candidate identities and revisions, provenance, score kind, retrieval components used and bounded match evidence. It never returns an allow decision.

The processing order is mandatory:

1. Authenticate and establish the original subject, delegated actor and requested environment. Resolve authorized discovery scope.
2. Resolve exact operation/program identifiers against their authorities first. Apply the same disclosure and freshness checks as search.
3. Search both eligible method and program projections; structured project/purpose constraints narrow the set before ranking. Search tags are not security predicates.
4. Rank sanitized metadata with dense/sparse/full-text fusion and optional approved ColBERT. Fetch no executable source during candidate retrieval.
5. Recheck selected candidates against current authorities. Reject removed operations, stale dependencies, expired programs, mismatched revisions and inaccessible metadata. Refill from eligible candidates within a bounded budget.
6. Determine suitability from action, resources, typed inputs/outputs, environment and dependency compatibility. Similarity top-1 alone is not uniqueness. Return program match, method-only, ambiguity or no-match.
7. Before describe, source fetch, classifier release or result return, check current disclosure rights again. Fetch approved program content from the authoritative artifact store only after the content-read check; verify its digest.
8. Before execution and every nested operation, apply current authorization, version fences and effect rules. Discovery freshness never replaces dispatch admission.

Existing `include_content=false` is useful response minimization, but the inspected searcher blanks content **after** optional reranking. It cannot prevent candidate bodies from reaching that reranker. The projection corpus therefore contains only approved metadata, and the adapter must invoke a disclosure guard before sending any candidate text to a model or external service.

RRF and ColBERT scores have different semantics. Preserve `score_kind`, calibrate thresholds separately and avoid comparing an old score to a new model's threshold. An ambiguous result remains ambiguous when classification is unavailable or prohibited.

## 5. Correct filtering before ANN and ranking

Authorization must constrain the relation read by every dense, sparse and full-text ranking arm **before** its rank/window/limit. Filtering a global top-k afterwards both risks disclosure and loses permitted candidates displaced by inaccessible results. A larger global top-k does not fix that design.

Use the existing server-derived eligibility pattern as a starting point. Materialize or safely join the current authorized partition/document set, bind its digest and policy revision, then run all ranking arms over that relation. Never accept raw SQL, caller-selected table names or an unverified namespace as a replacement. Apply identical boundaries to counts, facets, suggestions, navigation, graph expansion and exact fetch.

PostgreSQL vector index plans require explicit validation: filtered approximate search can under-return eligible rows depending on its execution plan and scan settings. Test adversarial distributions with many disallowed nearest neighbors. Use a correctly constrained iterative scan, partitioned index or bounded exact eligible-set search as appropriate; a logical predicate without measured recall behavior is insufficient. A fallback must keep eligibility inside the searched relation.

Current namespace grants can support an initial isolated corpus only when every member is allowed to discover all metadata in that partition. Mixed per-method permissions require the new eligibility adapter before activation. Give the retrieval service narrowly scoped workload credentials; do not query an unrestricted corpus with an administrative credential and rely solely on output redaction.

A policy change takes effect at the authority and disclosure guard before index convergence. Previously issued candidate sets are revalidated; stale retrieval caches cannot disclose bodies. If current authority cannot be established, refuse new protected discovery/release.

## 6. Bounded graph expansion

Graph edges may improve retrieval and explain a candidate: project owns operation, program depends on operation, operation produces a declared type, and a reviewed compatibility mapping connects typed parameters. Each edge has source/target revision and digest, relation type, origin, confidence class, projector revision and validity period.

Start only from authorized candidates. Check both endpoints and edge disclosure, constrain relation types, stop cycles and deduplicate. Initial configurable budgets are depth two, at most 100 visited nodes and at most 20 expansion candidates. These are proposed operational limits, not current API defaults.

Deterministic dependency edges come from admitted manifests. Inferred semantic links are suggestions; they cannot establish parameter compatibility, dependency completeness, policy inheritance or permission. Structural type compatibility still requires constraints, units and semantic revision checks. Program execution uses its authoritative dependency closure even when the graph is missing or stale.

The first release can ship safe retrieval without this expansion. Graph absence must be reported as a retrieval limitation, never treated as evidence that a program has no dependencies.

## 7. Ingestion, revocation and rebuild

The capability and program authorities publish an outbox event in the same transaction as their current revision, state and epoch change. A dedicated producer authenticates to the projection adapter. Authenticate the channel and producer; for asynchronous messages, verify a signature or equivalent verifiable publisher identity bound to audience, tenant and payload digest.

The proposed envelope contains event ID, producer identity, tenant/environment, aggregate identity, monotonic revision, action, source digest, projection digest and schema/projector revision. It carries allowlisted metadata only. A producer is authorized for explicit partitions and document kinds; no agent can write its own approved program into the search corpus.

The consumer handles events idempotently by aggregate/revision and records durable acknowledgments. Same revision plus same digest is a no-op; same revision plus different digest is quarantined. Older events cannot overwrite a newer projection or tombstone. Validate source provenance before indexing; preserve ordering without assuming global event delivery order.

Removal commits authoritative revocation first, then a tombstone and deletion request for text, chunks, embeddings and graph edges. Readers deny the item immediately through current authority, even if deletion delivery is lost. Retain minimal tombstones long enough to prevent replay; payload retention follows deletion policy. Report index lag separately from enforcement correctness.

Rebuild into a fresh generation from an admitted authority snapshot, replay its outbox watermark forward, compare counts/digests and negative cases, then switch the active generation atomically. Do not combine incompatible embedding revisions. Rollback changes the active projection generation without decreasing authority epochs or resurrecting revoked programs. Scrutator remains disposable; the authoritative program store and execution journal are never reconstructed from search snippets.

## 8. Recursion and degraded operation

Custodium's calls to Scrutator use a pre-bound trusted adapter with an exact operation contract, workload identity, private route, bounded timeout and receipt correlation. They do not call discovery to discover how to perform discovery. The same principle applies to policy lookup, authority reads, journal writes and secret-provider access.

If Scrutator is unavailable, exact operation or program resolution remains possible through authoritative stores, with full current policy and dependency checks. A typed service caller with a pre-bound operation requires no search. A discoverable cache entry may be reused only after the same fresh checks. Natural-language requests without enough exact evidence return a typed retrieval-unavailable/ambiguous outcome; they do not trigger unrestricted enumeration, direct provider calls or a fabricated match.

Loss of authority, artifact integrity or authorization is different from loss of the optional index: protected release and dispatch stop. Neither an old index nor Jev may replace those authorities.

## 9. Producer and consumer change graph

```mermaid
flowchart TD
  A["Capability authority"] --> P["Authenticated projector"]
  B["Program registry"] --> P
  P --> S["Scrutator projections"]
  I["Identity and policy"] --> G["Eligibility adapter"]
  A --> G
  B --> G
  S --> G
  G --> D["Custodium discovery"]
  D --> C["Agent and service clients"]
  B --> R["Authorized artifact read"]
  D --> R
  C --> X["Guarded execution"]
  R --> X
```

| Owner | Required change |
|---|---|
| Capability authority | Stable operation descriptors, exact revisions/epochs, disclosure checks and transactional outbox. |
| Program registry | Approved metadata projections, authoritative source reads, closure/expiry/revocation checks and outbox. |
| Scrutator adapter | Closed records, partition/eligible-relation enforcement, safe ranking, authenticated ingest/delete, revision ordering and rebuild evidence. |
| Custodium discovery | Two-corpus search, suitability decision, current body-release checks and deterministic fallback. |
| Agent/service clients | Consume typed candidates and contracts; generate missing programs only when needed; preserve task and principal context. |
| Evaluation/operations | Compare authorized recall, ambiguity, no-model reuse, latency, cost, index lag and negative disclosure cases. |

## 10. Acceptance evidence

The integration is admissible only after reproducible tests show the following:

- Unique suitable operation/program matches invoke neither Jev nor a generative reranker; method-only returns usable specifications.
- Unauthorized nearest neighbors cannot enter candidate bodies, scores/count disclosures, reranker input, graph expansion or exact fetch.
- Changing `project` or an opaque ID cannot widen rights. Revocation between search, rerank, describe, artifact fetch and dispatch is enforced.
- Duplicate/reordered upserts and delete-then-late-upsert cannot resurrect an item. Lost invalidation events cannot permit stale reuse.
- One changed operation removes its dependent program eligibility while unrelated projects retain eligible programs.
- Secret canaries and tenant-specific payloads never enter embeddings, summaries or ordinary logs.
- Rebuilt generations preserve admitted provenance and denial behavior; stale source/manifest digests are refused.
- Scrutator outage preserves authorized exact invocation and safe abstention; authority outage does not become an allow.
- Filtered ANN recall and score thresholds are measured on the actual database/index configuration, with dense/sparse/full-text and optional ColBERT paths reported separately.

## Public source references

- [API route inventory](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/documentation/reference/api.md).
- [Request and response models](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/db/models.py).
- [Search paths and disclosure ordering](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/search/searcher.py).
- [SQL ranking and eligibility implementation](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/db/repository.py).
- [Namespace and principal boundaries](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/auth/dependency.py).
- [Existing closed non-authorizing capability projection](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/capability_projection.py).
- [Graph-provenance proposal and explicit activation limits](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/documentation/explanation/relationship-graph-namespace-provenance.md).


## Outcome, skill and data-reference extension

The [outcome resolver](13-outcome-resolver.md) adds authorized retrieval of skill/blueprint metadata and current data references alongside operation and program metadata. Each object retains its authority, version, provenance, eligibility and freshness semantics. Do not treat a blueprint as executable code, a cached answer as a current result, or an index hit as a grant. Producer changes update derived projections; current authority still fences use when events lag. Measure retrieval, workers and any model use together through [the evaluation protocol](14-evaluation-and-learning.md).
