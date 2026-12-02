# Custodium Arcana: security and access

Version: 0.1. Date: 2026-12-01. Status: normative target controls and threat model. This document does not certify an existing deployment.

## 1. Security objective

Custodium must let an authorized caller exercise a bounded capability without obtaining the credentials that make the target operation possible. Authentication identifies the caller; authorization determines whether a specific action on a specific resource is allowed now; the trusted execution path applies that decision. Search relevance, model confidence, a cached program and presence on the private network do not replace any of these steps.

The non-disclosure objective is precise: target credentials must not reach the calling agent, its model context, generated programs, untrusted sandbox, general logs, retrieval indices or unauthorized results. A trusted adapter may transmit the credential to the intended target authentication endpoint when the protocol requires it. Claiming that a provider credential never leaves any process or never reaches its provider would be inaccurate.

Raw values are handled only in the minimal trusted secret and adapter path. Sanitizing output is defense in depth, not a proof that arbitrary hostile code can safely receive a secret. Therefore generated code never receives the value in the first place.

## 2. Trust zones and authority

| Zone | Holds | Raw target credentials | Authority limits |
|---|---|---:|---|
| Agent/model | Intent, authorized specifications, parameters and permitted results | Never | Cannot assign identity, grants, routes or trust level |
| Public/private ingress | Transport, bounds and verified request context | Never | Cannot override Auth decisions |
| Retrieval/classification | Approved metadata and bounded candidate sets | Never | Proposes candidates; cannot authorize or choose secret-provider routes |
| Control plane | Registry, manifests, mandates and decision references | No raw value | Cannot declare external effects successful without evidence |
| Program sandbox | Untrusted source, permitted intermediate data and bounded RPC | Never | Calls only mediated capabilities |
| Trusted adapter | Pinned fixed-function operation and necessary temporary credential | Only when required | Cannot enlarge operation, resource or lease scope |
| Secret plane | Encrypted providers, key hierarchy and lease resolution | Yes, minimally | Does not infer task intent or grant user authority |
| Audit/artifact plane | Redacted receipts and access-controlled evidence | Never in ordinary audit | Cannot turn retained evidence into a fresh grant |
| Operator administration | Reviewed provider and policy management | Only through a separately governed reveal path, if implemented | Must use Auth identity and explicit high-risk authority |

Auth Arcana is the sole ecosystem authority for identities, agent credentials, PATs, M2M clients, membership and ReBAC semantics. Custodium may cache bounded verification material and decision references; it must not become an independent issuer of agent keys or an alternate membership database. Local bootstrap establishes trust with the configured Auth authority. Standalone or disconnected operation requires an explicitly approved compatible trust profile, not a silent local-admin bypass.

Every decision considers subject, acting workload, delegation chain, operation, target resource, tenant, project, environment, task/purpose, time, network context and risk. Client-supplied values are validated against server-established facts. Untrusted text cannot elevate a field from an asserted purpose into an approved mandate.

## 3. Credentials, tokens and delegation

An agent's credential authenticates its own identity to Custodium. It is configured in a transport credential provider outside the model. Where a durable PAT is necessary, Auth Arcana issues and revokes it; Custodium does not store a parallel plaintext agent-key authority. Workload profiles should prefer short-lived credentials and authenticated private transport where supported by the existing identity contracts.

A protected HTTP MCP endpoint validates issuer, intended audience, lifetime and applicable token constraints. The transport sends authorization on every request. Credentials must not be placed in URL parameters. Missing, invalid or expired authentication receives HTTP 401; insufficient transport permissions receive HTTP 403. Resource metadata and authorization-server discovery follow the pinned MCP profile. See [MCP Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), checked 2026-12-01.

An incoming bearer token is never blindly forwarded to an unrelated downstream API. A target request uses a target-specific credential or a properly scoped delegated token issued for that target. The original subject and actor remain in verifiable delegation and audit context. A gateway service account must not erase the originating principal and thereby create a confused deputy. The official [MCP security guidance](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices) forbids token passthrough and explains audience-boundary risks; checked 2026-12-01.

Private and public ingress audiences are explicitly configured. If both map to one canonical resource, that equivalence is declared and tested; wildcard audience acceptance is prohibited. Session IDs, execution IDs, artifact IDs and candidate-set IDs are references, not bearer grants. Every read, resume, cancel and download verifies the current context.

## 4. Risk, network and data classification

Risk, effect, data and network are independent dimensions. A read can disclose highly sensitive data. An additive write can communicate externally. A nominally idempotent operation can still require approval. Registry owners declare these dimensions; deterministic policy evaluates actual arguments and resources.

| Wire `risk_class` | Typical operation | Default admission posture |
|---|---|---|
| `read` | Non-sensitive authorized metadata discovery | Scoped identity and discovery policy; strict output limits |
| `read` | Scoped read of non-public application data | Resource authorization and data-release policy |
| `write_reversible` | Bounded reversible application mutation | Explicit capability grant, idempotency/recovery contract and durable audit |
| `write_irreversible` | Destructive change, publication, external communication, deployment or financial effect | Task-bound authority plus policy-required approval and target preconditions |
| `privileged` | Identity, policy, provider, credential lifecycle or trust-root administration | Separate operator/control surface and strongest applicable authorization |

This table defines minimum scrutiny, not an unconditional permission. Existing explicit task authority can satisfy a required approval when its scope, parameters, expiry and obligations match; the implementation must not force redundant approvals without a policy reason. Conversely, calling an operation through Code Mode cannot remove approval required by its underlying contract.

The schema's network classes are `mesh_only`, `edge_allowed` and `provider_egress`. `edge_allowed` makes an operation eligible for explicitly scoped external admission. `provider_egress` describes a controlled outbound dependency and does not itself permit external ingress. The deployment policy separately evaluates ingress origin and destination binding, so the descriptor label cannot collapse those two decisions. Operator-only access is a policy obligation on the administrative surface, not an additional wire enum, and is unavailable through ordinary agent tools even on the mesh.

The wire data classes are `public`, `internal`, `confidential` and `restricted`. Raw credential material is excluded from the discoverable data corpus altogether; assigning it a data class would not permit model-facing output. Metadata may itself be sensitive; project membership, resource names, method descriptions and audit counts require appropriate visibility. A public repository example does not imply that the corresponding live operation or dataset is public.

### 4.1. Reference access profiles

These profiles are inputs to Auth policy design, not hard-coded role grants. A cell marked eligible still requires the concrete resource and task decision.

| Profile | Discover | Scoped reads | Application writes | External effects | Secret/policy administration |
|---|---|---|---|---|---|
| Internal reader agent | Eligible within scope | Eligible within scope | Denied unless separately granted | Denied unless separately granted | Denied |
| Internal executor agent | Eligible within scope | Eligible within scope | Eligible under mandate | Eligible only with explicit grant | Denied |
| Project service workload | Its registered dependencies | Contract-bound | Contract-bound | Only registered dependencies | Denied |
| External delegated agent | External-visible subset | External-enabled subset | Explicit external grants only | Explicit external grants only | Denied |
| Project maintainer | Project-owned metadata | Policy-bound | Reviewed management scope | Policy-bound | No implicit ecosystem authority |
| Authorized operator | Policy-bound | Policy-bound | Policy-bound | Policy-bound | Separate high-risk capability and re-authentication where required |

The effective grant is the intersection of subject rights, delegation, task mandate, operation policy, resource constraints and ingress profile. A denial in an authoritative constraint cannot be overridden by a broader label or a classifier recommendation.

## 5. Enforcement points and time-of-check races

Authorization is evaluated at discovery, description, admission, dispatch, secret use, resume and result release. The stages serve different purposes. Discovery prevents metadata disclosure. Admission rejects unsuitable work early. Dispatch protects the actual effect after a queue delay. Secret use protects the credential. Result release protects information after execution.

A decision carries the relevant policy revision, scope, obligations and validity window. The executor binds operation and schema versions, resource preconditions, input digest and execution ownership epoch. Dispatch requires the concrete target-side fence or durable permit/drain protocol defined in [Architecture, section 3.1](02-architecture.md#31-effect-fences-and-contract-cutover). A worker may pause after a version check, so that check and a lease expiry are not sufficient barriers. If API, grant, mandate, adapter or runtime eligibility changed, the operation is rejected or re-admitted according to policy. Unresolved old permits block a controlled incompatible rollout until completion, verified cancellation or an independently proven hard fence and target drain.

Approval is bound to the exact operation or approved plan scope, input/resource constraints, task, subject/actor, expiry and applicable versions. A changed target, amount, environment or operation digest invalidates the corresponding approval. `resume` consumes an existing valid decision; it does not issue one. A resumed or reused program receives fresh checks for each new call.

Revocation is ordered and propagated to execution nodes, lease resolvers, program eligibility and result stores. Nodes report the revision they have applied and reject work when they exceed the allowed freshness window. An in-flight effect cannot always be withdrawn; revocation prevents the next effect and triggers reconciliation of work already sent. User-visible state must not imply that revocation erased an external mutation.

Before delivering a result, the server checks current permission to its content and destination. If permission was lost, it returns safe status such as result withheld while retaining the actual effect state in protected audit. It must not re-execute the operation to satisfy a later delivery retry.

## 6. Discovery, classification and data release

Scrutator indices are derived retrieval aids. Authorized scope is applied before metadata is released, and returned candidates are revalidated against the current registry. A stale index hit cannot make a revoked program visible as reusable. Hidden methods must not leak through raw candidate counts, score explanations, autocomplete, cache keys or error suggestions.

Program retrieval first searches safe descriptors for approved, parameterized source. Fetch the source separately from the program store after current disclosure checks; do not embed program bodies by default. Captured arguments, prior user outputs and embedded credentials are not eligible corpus material. Program tags and dependency edges support search and invalidation but do not replace current permission checks. Vector similarity is not proof of matching intent, output semantics or authorization.

Jev sees only the minimal authorized candidate information and sanitized state permitted for hosted classification. Routing through Model Connector remains controlled external egress even though Custodium reaches Model Connector over the private mesh. Sending a full task transcript, confidential document or secret descriptor to the classifier requires an applicable data policy; the default is to exclude such material. No model output can select a raw provider path or change a permission.

Data-flow policy considers compositions. Permission to read confidential records and permission to send a message do not automatically permit sending those records externally. Per-object labels are insufficient for arbitrary JavaScript: code can base64-encode data, reconstruct strings, aggregate values or let a protected bit decide whether to make a call. Prompt instructions inside API results are also data, not authority to change the task.

The MVP MUST use host-owned conservative whole-run taint. Before any source value becomes observable to the sandbox, the host joins its classification with the current run classification and unions its provenance and tenant/resource release constraints into the run's obligations. The host obtains these labels from verified input policy and trusted adapter/artifact metadata, never from a label supplied by the generated code. Source constraints accumulate conjunctively: every source's release policy must permit the destination. A value from an additional tenant therefore narrows permissible disclosure rather than enlarging authority.

All later capability arguments and destination choices, output, code-produced logs, errors and artifacts inherit this accumulated restriction, including decisions influenced only through control flow. The host serializes taint updates and sink admission; protected results cannot become visible before their restrictions are installed. It persists taint across pause, replay and resume. Reconstructing objects, catching exceptions, returning a supposedly public constant or starting a different branch does not clear the run state. If the host cannot enforce the required constraint at a destination, confidential-read/external-send composition is forbidden for that execution profile.

Only a separately admitted trusted declassification capability may release a lower-class result. Its reviewed transformation, protected source, destination, scope and authorization are part of the capability contract. It must not accept arbitrary bytes from the untrusted program as proof of a safe transformation. The original sandbox remains tainted because it still knows the input; the declassifier can publish a controlled artifact or deliver an approved result through its own trusted path. A new clean continuation may receive that released artifact with verified provenance. Custodium-managed continuations preserve provenance across copied data, new requests and program reuse. A fresh untrusted request cannot assert a lower classification; verified input policy must establish it, and missing provenance required for a release causes denial rather than an assumption of public origin.

This rule covers the application's mediated data and control-flow channels; it does not claim universal language-level noninterference or elimination of every timing and shared-resource side channel. Execution profiles must minimize externally observable diagnostics and timing distinctions, and must prohibit compositions whose required isolation cannot be demonstrated. The conservative whole-run rule is intentionally more restrictive than value-level taint and may reject otherwise harmless transformations until a trusted release capability exists.

Raw secrets follow a stricter protocol than confidential application data: `get_secret` and raw reveal are absent from the agent interface, secret values never become sandbox inputs, and a trusted adapter receives only an operation-bound lease. Whole-run taint is not permission to inject a credential into arbitrary generated code. Provider responses, diagnostics and artifacts are checked for credential material before sandbox delivery; suspected credential-bearing output is withheld, recorded with safe metadata and handled through the secret-plane incident path.

## 7. Secret custody and provider lifecycle

Secret descriptors contain logical identity, project/application/environment, purpose, owner, classifications, aliases, lifecycle and provider binding. They never contain raw values. Provider locators and sensitive metadata remain in private control records. An active secret version has one source of truth. Provider migration, rotation and rollback have explicit before/after receipts and cannot silently copy a value into a fallback store.

`SecretLeaseRef` is an opaque server-side reference bound to executor audience, operation, resource scope, secret slot, version, lifetime and use budget. Obtaining or guessing the reference alone is insufficient to resolve it. Lease resolution verifies the trusted workload and current authority. A lease cannot be transferred to generated code or reused for another operation.

The native encrypted provider must use reviewed cryptographic primitives and separate key material from stored ciphertext and backups. Key hierarchy, recovery, hardware integration and cipher implementation require a dedicated reviewed decision. The specification deliberately does not invent a new cipher or assert that encryption at rest solves a compromised trusted adapter. Restore invalidates derived leases and sessions before use.

An external secret provider is accessed through a narrowly scoped trusted client. Provider unavailability produces a typed error. No plaintext fallback, broad export, alternative unapproved provider or raw-secret handoff to the agent is allowed. Rotation should not unnecessarily invalidate unrelated programs when their logical secret slot and authority remain compatible; changed scope or secret policy does invalidate affected eligibility.

The agent surface supports execution and credential enablement requests, not raw secret retrieval. The broader adopted product boundary may later include operator `READ_ONCE`; it requires a separate trusted UI, explicit high-risk authorization and a clear warning that a revealed value cannot be made uncopiable. It remains unavailable to models, classifiers and the agent MCP. Absence of a trusted executor creates work to add one rather than escalating to reveal.

## 8. Sandbox, adapter and network restrictions

Untrusted programs have no host filesystem, process spawning, credential environment, package installation, arbitrary dynamic imports, unmanaged sockets or direct HTTP client. All external effects cross the capability RPC bridge. The host validates operation IDs, schemas, versions, resource constraints and budgets on every call. Static analysis supplements runtime enforcement and cannot replace it.

Trusted adapters receive pinned manifests and minimum network access. HTTP adapters resolve registered route templates rather than arbitrary URLs. They validate path/query/body fields, content types, redirects, destination identity and size limits. Redirects cannot move credentials to an unapproved host. DNS changes and proxy settings cannot turn an allowed logical route into an arbitrary internal or external destination. Internal mesh destinations are allowed only through their registered bindings; a blanket rule that trusts every private IP is insufficient.

Database adapters use named operations and parameterized queries. Command adapters execute reviewed commands and constrained arguments under dedicated identities. Neither generic SQL nor arbitrary shell strings are exposed as an escape hatch. Filesystem and artifact paths use server-created scoped handles and reject traversal or cross-tenant access.

Per-execution limits cover CPU, memory, wall time, RPC calls, fan-out, retries, output, artifacts and provider cost. A sandbox denial must not be catchable in a way that enables a forbidden operation through a second unguarded path. Multiple allowed operations remain subject to aggregate budgets and composition policy.

## 9. Audit, retention and recovery

Durable receipts record who acted, on whose behalf, the task/mandate, operation/program/runtime revisions, decision references, target category, timing, usage and observed effect state. General audit excludes bearer tokens, provider credentials, raw sensitive inputs, response headers and private routes. Sensitive evidence uses separately encrypted, access-controlled artifact storage with explicit retention.

Mutations require a durable pre-effect record and a recoverable outcome path. If the mandatory journal cannot accept the record, the effect is not dispatched. A transactional outbox may decouple downstream audit export, but it must not lose the local durable evidence needed for recovery. Logging failures must not be disguised as success; denial logging is bounded to avoid turning unauthenticated floods into resource exhaustion.

Cache retention, program eligibility, replay retention and audit retention are separate. Deleting reusable code does not delete required incident evidence. Keeping an execution receipt does not permit replaying its effect or releasing its old result to a new caller. Backups preserve these distinctions and are tested for restore-induced duplicate effects.

After an uncertain mutation outcome, the state is `UNKNOWN` until readback, a reliable target receipt or authorized reconciliation resolves it. Automatic retries are allowed only under the operation's idempotency contract. Compensation is a new authorized effect. Cancellation means stopping further work where possible, not a promise of atomic rollback.

## 10. Required adversarial acceptance cases

The security suite must exercise actual boundaries, not merely assert configuration values. It includes cross-tenant execution and result reads, wrong-audience and expired credentials, revoked mandates, stale registry/program epochs, changed approval parameters, unauthorized external ingress and attempts to spoof principal/actor fields.

Sandbox cases include filesystem and process access, direct network calls, unrestricted imports, resource exhaustion, undeclared capabilities and malicious output. Adapter cases include credential-bearing redirects, path traversal, host/DNS changes, header injection, malformed schema references and attempts to select an unregistered provider route. Tests use synthetic secrets and demonstrate that they do not appear in model output, logs, traces, errors, caches or artifacts outside the permitted trusted path.

Lifecycle cases include revocation between admission and dispatch, revocation before result release, crashes before and after a mutation, concurrent duplicates, changed payload or contract with an old idempotency key, TEST/production and target-account deduplication isolation, replay divergence, stale-owner dispatch, failed compensation and backup restore. A worker paused after its final check but before send must keep its old dispatch permit in the drain set; a timed kill must not let a contract rollout ignore an unresolved request. Retrieval cases include poisoned descriptions, stale indices, unauthorized candidates, misleading nearest-neighbor matches and classifier output outside the bound set.

Information-flow cases must include base64 and reconstructed-string exfiltration, branch-only external calls after a confidential read, confidential errors, logs and artifact filenames, asynchronous taint/sink races, replay after taint accumulation and attempted label reset through program reuse. The tests must show that a trusted declassification releases only its approved product and does not clear the originating sandbox's taint. Synthetic credential responses must be withheld before delivery, rather than merely labeled as confidential.

Passing these cases is necessary but does not justify absolute security claims. The release evidence identifies the tested runtime, adapter digests, isolation profile and remaining limitations. See [Acceptance](08-acceptance.md) for measurable release gates.

## 11. Public repository and deployment separation

The public repository contains product source, contracts, synthetic examples, tests and English documentation. It must not contain credentials, actual private operational URLs/IPs/hostnames, installation identifiers, production exports, private canon dumps or sensitive audit bundles. Public vendor documentation links and generic product names are acceptable. A secret scanner is useful but cannot prove that all operational metadata is safe; publication review also checks examples and copied evidence.

Deployment configuration, provider bindings, trust roots and private evidence remain outside public history. Public issues and pull requests use sanitized reproductions. Security incident handling can reference an opaque private record without publishing its contents. Release documentation states exactly which integrations are implemented, tested and enabled, preserving the distinction between the target specification and observed readiness.

## 12. References

In addition to the MCP sources above, [Tool Annotations as Risk Vocabulary](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/), checked 2026-12-01, explains why MCP annotations are descriptive hints rather than enforcement. Custodium's policy uses reviewed operation contracts and runtime controls; it does not trust a remote `readOnlyHint` to establish safety. The source register is maintained in [Sources](09-sources.md).
