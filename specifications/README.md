# Machine-readable proposals

The schemas in this directory define **proposed Custodium contracts**. They do not claim compatibility with an existing Auth, Model Connector, Scrutator or agent-runtime endpoint. Producers and consumers must approve the precise mapping before implementation.

## Schemas

| File | Role |
|---|---|
| [operation-descriptor.schema.json](schemas/operation-descriptor.schema.json) | Versioned operation metadata and its security-relevant classification |
| [capability-request.schema.json](schemas/capability-request.schema.json) | Caller intention for a typed invocation; identity comes from transport context |
| [program-manifest.schema.json](schemas/program-manifest.schema.json) | Reusable-code identity, dependencies, lifecycle and evidence references |
| [authorized-candidate-set.schema.json](schemas/authorized-candidate-set.schema.json) | Proposed server-bound candidate set for a registered classification template |
| [invalidation-event.schema.json](schemas/invalidation-event.schema.json) | Projection notification after an authoritative epoch/revision change |
| [discovery-result.schema.json](schemas/discovery-result.schema.json) | Filtered selection outcome, without execution permission |

The documents use JSON Schema 2020-12. Schema IDs are URNs; they are not network endpoints. Examples use synthetic IDs and repeated-byte digest placeholders. An example `approved` state or evidence reference is a fixture, not a production approval.

## Semantic checks beyond JSON Schema

`schema_digest` hashes the canonical input, output and error schemas. `contract_digest` hashes the canonical execution-relevant contract: operation identity/version, those schema digests, semantic revision, effect/idempotency properties, risk and data classification, network/environment constraints, response-policy revision, required capability identifiers and adapter digest. Exclude presentation text and the digest fields themselves. The first implementation must pin a canonical JSON encoding and exact field list in its conformance fixtures. `CapabilityRequest.contract_digest` must equal the selected operation's `contract_digest`; matching only a schema hash is insufficient. Epochs are current compatibility fences checked separately, not a caller's authority claim.

Before admission, trusted code must recompute code and contract hashes, validate referenced schemas, prove the complete transitive dependency closure, reject cycles or unbounded dynamic dependencies, reconcile `project_ids` with that closure, verify actual evidence, establish the current runtime/adapter versions and check the current authoritative state. It must check that `expires_at` is after `created_at` and within the maximum policy lifetime. Reused manifests are immutable; lifecycle transitions and revocations are maintained in the authoritative store.

Each `OperationDescriptor` is a concrete deployment/account binding: `(operation_id, operation_version, environment, target_binding_id)`. Logical operations offered in more than one environment or account have separate descriptors and epoch domains. `target_binding_id` is an immutable, server-resolved, non-secret identifier; reusing it for a different account or destination is forbidden. The contract digest includes this binding. Discovery may withhold the opaque binding when its disclosure policy requires it, while the server preserves the binding internally.

A `ProgramManifest.eligibility` admits one environment per immutable revision. Every API dependency must match that environment and an exact listed target binding; `resource_constraints` must cover every `(operation_id, target_binding_id)` dependency. Resolve every `{ref, digest}` against the authoritative immutable constraint/policy record and verify the digest before admission or reuse. Unknown, missing, stale or broader-than-admitted records fail closed. Disclosure separately constrains metadata, source and released results; data constraints bound classification and permitted sinks. These are ceilings intersected with current authorization, not grants. A generic code digest may be shared, but use in a different environment/account needs a separately admitted manifest and dependency snapshot. Numeric equality of epochs across environments/accounts is never compatibility evidence.

For invocation, compare the requested project/environment/resources with the verified caller and mandate and bind them to the server-resolved target. Require an idempotency key where the operation's effect contract demands one. Deduplication uses tenant, environment, immutable target/account binding, operation and the defined business-action identity, with effective identity when semantically required; a different payload or contract under an existing key is a conflict, not a fresh effect. Never accept principal, tenant authority, grants or credentials from extra body fields. A matching `contract_digest` cannot confer permission.

`dynamic_dependency_scopes` is reserved metadata for a bounded future extension. For the first implementation it must be empty; every possible invoked operation must appear explicitly in `api_dependencies`. The field does not permit wildcard authority or runtime discovery from inside a program.

Candidate bindings require authenticated issuer provenance, current principal/disclosure scope, an unexpired lifetime, exact candidate IDs and template revision. The proposed schema is **not** the current Model Connector request DTO. The current connector's whitelist and shadow-only behavior remain in effect until a reviewed extension is released.

Invalidation notifications may be duplicated, delayed or reordered. The consumer applies monotonic epochs and idempotent event IDs within their tenant/environment scope. An operation/project event invalidates all matching target bindings in that scope unless a later reviewed contract narrows it explicitly. Dispatch safety uses the authoritative fence independently of notification delivery and the target-fence or durable dispatch-permit protocol in the architecture; a final cache read alone does not close the check-to-send race.

## Data files

- [Ecosystem coverage](ecosystem-coverage.json): public-safe product scope and applicability; not a deployed API inventory.
- [Delivery graph](delivery-graph.json): package dependencies and priorities; not native task records.
- [Synthetic examples](examples/): schema-consistency fixtures.

The executable version of these checks belongs to the first implementation package. The initial specification review validates syntax, example conformance, graph acyclicity and link integrity; it does not represent runtime acceptance.

## Outcome-resolution documentation amendment

[program-library-roadmap.json](program-library-roadmap.json) contains 12 documentation packages and 18 typed edges refining the original delivery graph. It is not a second task tracker. [Outcome resolution](../docs/reference/13-outcome-resolver.md) and [evaluation](../docs/reference/14-evaluation-and-learning.md) define proposed semantics, not new fields in the strict v1 invocation schema. A general resolver/worker contract needs an explicit version and advertised registration through the existing three tools.

## Error-serialization boundary (`CustodiumError` vs producer `exec.error_schema`)

Custodium separates the core transport/MCP error envelope from an operation's producer-domain `exec.error_schema` (Talomnia C164/C455):

1. **Core transport/MCP error object (`CustodiumError.to_dict()`):** every failed `custodium.search`, `custodium.describe`, or `custodium.execute` call emits the core Custodium error envelope `{"code": "<UPPERCASE_CORE_CODE>", "message": "...", "details": {...}}` (wrapped as `{"profile": ..., "error": ...}` on the MCP tool surface). Core `code` values are uppercase governance/transport codes (`AUTHZ_DENIED`, `INVALID_ARGUMENTS`, `UPSTREAM_ERROR`, `BUDGET_EXCEEDED`, `OUTCOME_UNKNOWN`, etc.), and `details` preserves invocation/effect metadata (`invocation_id`, `effects`, and adapter diagnostics such as `upstream_code` when emitted).
2. **Producer-domain `exec.error_schema` projection:** an operation's `exec.error_schema` (typically a closed lowercase `{"code": "<lowercase_producer_code>", "message": "..."}` object with `additionalProperties: false`) governs the producer-domain error projection `{"code": err.details["upstream_code"], "message": err.message}` whenever an adapter emits `details.upstream_code`. Producer error schemas never silently replace or strip the core `CustodiumError` transport envelope, its uppercase core `code`, or its `invocation_id`/`effects` receipt metadata.
