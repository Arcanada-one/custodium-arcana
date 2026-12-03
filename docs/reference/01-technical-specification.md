# Custodium Arcana: technical specification

Documentation revision: 0.2. Date: 2026-12-03. Status: implementation specification, not a deployment or security certification.

## 1. Product outcome

Custodium Arcana is the open-source Secret & Capability Broker for the Arcanada ecosystem. It provides a common admission and execution boundary for agent tools and application API calls between projects. A caller discovers an authorized method or an approved reusable program, supplies parameters, and receives an authorized result. Custodium checks identity, authority, contract freshness, budgets and execution conditions. A trusted adapter contacts the target and uses the required credential without exposing it to the caller or generated code.

The gateway is logically unified and physically distributable. It must not require every request to traverse one central machine. Project or regional execution nodes share the same contracts and policy semantics, accept verified registry revisions and preserve identity and audit provenance. A local node may execute close to its target while enforcing the same controls.

The required outcomes are safe execution, progressive discovery, reusable programs with selective invalidation, and measurable reduction of total accepted-task cost. Token savings alone are insufficient if routing mistakes, retries or verification costs increase. No percentage reduction is considered achieved before the benchmark defined in the acceptance criteria.

## 2. Basis and implementation status

This specification extends the already adopted Custodium product boundary. It does not create a second ecosystem identity authority or replace task, knowledge, model or verification owners. It adds the required inter-project routing policy, Code Mode interface, retrieval of methods and programs, program lifecycle and controlled classification fallback.

| Area | Planning baseline | Required outcome |
|---|---|---|
| Custodium | Adopted product architecture is available; architecture is not runtime evidence | Independently verifiable runtime, contracts and distribution |
| Agent MCP integration | A limited stdio/loopback identity surface and in-process confirmations are the observed starting point | Authenticated private network ingress and durable execution/approval state |
| Identity | Auth Arcana owns ecosystem identity and common authorization | No independent Custodium agent-key issuer |
| Retrieval | Scrutator provides existing search capabilities | Authorized retrieval over operation descriptors and approved programs |
| Classification | Model Connector uses registered decision templates | Bound candidate sets, evaluated routing templates and optional promotion |
| Integrations | Existing individual connections do not establish ecosystem coverage | An owner and migration evidence for every application call edge |

The baseline must be refreshed when implementation starts. Private operational evidence belongs in the deployment owner's restricted records. Public examples must remain synthetic. A specification, schema, mock endpoint or green unit test must not be described as a production deployment.

## 3. Scope

After migration, all agent-initiated application capability calls and all application API calls between Arcanada projects pass through the Custodium execution boundary. REST, MCP, RPC and approved command adapters share one authorization model. Internal targets are reached over a private local or mesh network. Public service origins are not a fallback for failed private routing.

| Service family | Examples of covered capabilities | Additional constraints |
|---|---|---|
| Identity and access | Identity verification, membership, delegation and access decisions | Auth Arcana remains the authority |
| Agents and orchestration | Start, stop, delegate, supervise and inspect workloads | Preserve original principal, task mandate and budgets |
| Work management | Muneral task state, queues and dependency operations | Task owner validates lifecycle transitions |
| Knowledge and contracts | Datarim, Knowledge Contract, resolution and knowledge access | Provenance, version and data-use restrictions |
| Retrieval and evidence discovery | Scrutator search and evidence discovery | Search scores do not grant authority or establish independent verification |
| Models and prompts | Model Connector, Prompt Assembly and inference | Controlled data release, costs and credentials |
| Storage and documents | Disk Arcana and file/document operations | Tenant isolation, size limits and scoped artifacts |
| Product applications | Websites, workspaces, support and bots | User authority and TEST/PROD separation |
| Infrastructure delivery | Reviewed commands, builds, deployments and monitoring | Narrow capabilities; no unrestricted shell proxy |
| External providers | Approved SaaS, model and communication APIs | Destination allowlists and trusted egress adapters |

The complete inventory and coverage status are maintained in [Integration inventory](06-integration-inventory.md). An unknown or undocumented connection is not counted as covered. Coverage is measured by call edges and exercised behaviors, not only repository count.

Storage replication, mesh transport, a service's own database access, local function calls and health probes are execution infrastructure rather than application capabilities. They still require workload identity, restricted networking and appropriate audit. They must not become a generic channel for new inter-project operations. Identity exchange, policy retrieval, secret-provider access and execution-journal writes use the narrow control path in [Architecture](02-architecture.md), preventing gateway recursion. An application-level exception requires an owner, scope, reason, expiry and closure evidence.

## 4. Ownership boundaries

Custodium owns admission, executable capability bindings, programs, execution, leases, provider adapters, transport adapters, isolation, security receipts and its operator surfaces. It may provide a native encrypted secret provider and external provider adapters. Each active secret version has one explicit source of truth; replication or migration is a separate operation.

Auth Arcana owns identities, agent credentials, PATs, M2M clients, membership and ecosystem ReBAC semantics. Custodium applies its decisions at each boundary. Knowledge Contract supplies task meaning and success criteria; Muneral owns task lifecycle; Agent runtime supplies the requested outcome and mandate; Talomnia supplies roles, skills and blueprints; Scrutator supplies derived retrieval and evidence discovery; Model Connector owns model access and classification decisions. The proposed resolver controls conditional specialist delegation under the same authority. See [outcome resolution](13-outcome-resolver.md). Independent verification remains with the designated verifier and task-acceptance contract. A Custodium receipt proves what its execution boundary observed. It does not replace the authoritative target-system state or an independent task acceptance decision.

## 5. Retrieval and execution journeys

### 5.1. Discover a usable program or method

The caller uses `custodium.search` with a natural-language intent or structured constraints, then `custodium.describe` for the selected contract. Admission establishes tenant, subject, actor, environment and discovery rights from verified identity. It limits the searchable corpus before returning metadata. Exact identifiers and aliases take the deterministic path. Scrutator supplies lexical, vector, graph and hybrid retrieval over both operation descriptors and approved reusable programs.

The fast path returns a uniquely suitable, authorized, current candidate without a paid classifier or generative model. Suitability includes the requested action, target project and resource, environment, input/output compatibility and program dependency validity. A nearest-neighbor top result is not sufficient. Score thresholds, score margins and abstention rules must be calibrated against labeled cases. Search must preserve the caller's intent rather than silently substituting an easier action.

The result has one of four semantic outcomes:

| Outcome | Meaning | Required caller behavior |
|---|---|---|
| `program_match` | A current approved program satisfies the intent and constraints | Supply validated parameters and request reuse |
| `method_only` | Suitable method contracts exist; no usable program covers the request | Use an already admitted typed direct call if sufficient; otherwise the proposed resolver links scoped development and admission |
| `ambiguous` | Several materially different interpretations remain | Clarify or request optional bounded classification |
| `no_match` | No sufficiently supported authorized candidate exists | Return a scoped gap or use admitted resolver escalation; do not invent an API or reinterpret denial as absence |

An ambiguity may use paid hosted Jev through Model Connector after deterministic retrieval. Classification is optional, budgeted and advisory. It cannot expand the candidate set or grant access. Authorized exact-ID lookup and an adequate fast retrieval match never require Jev. Derived indices are asynchronous; the current registry and policy guard remain authoritative at describe, admission and dispatch. See [Classification](05-classification.md) and [Scrutator integration](10-scrutator-integration.md).

### 5.2. Reuse an approved program

Reuse requires an immutable program digest, successful admission status, valid reuse lifetime, compatible input, appropriate tenant/environment scope and a valid transitive dependency closure. Current authorization is checked for each actual nested operation. A previously successful run or an old approval is not a fresh grant. An invalid program returns `PROGRAM_STALE` or another typed reason and is removed from eligible retrieval results. Its audit evidence may remain under a separate retention policy.

### 5.3. Develop and admit a missing method

In the proposed outcome-resolver extension, the caller does not decide that code generation is required. The resolver distinguishes missing content, missing arguments and a missing reusable method. It may delegate scoped research or development to an authorized worker, which can use a model through the model authority when necessary and permitted.

Candidate source is not executable merely because it was generated. It needs a parameterized manifest, provenance, declared dependencies, relevant positive and negative checks and admission for its defined scope. A narrow private program may have a narrow admission profile; it still cannot skip safety or current authority. The gateway does not accept arbitrary unreviewed source for immediate execution. The current portable gateway runs registered programs; a general worker lifecycle is not implemented by this specification update.

Only the trusted dispatcher performs external effects. A single successful answer or execution does not automatically promote a program to the shared library. See [outcome resolution](13-outcome-resolver.md), [cache and invalidation](04-cache-and-invalidation.md) and [evaluation](14-evaluation-and-learning.md).

### 5.4. Typed service-to-service invocation

A service that already knows the operation sends `CapabilityRequest` to `POST /v1/invocations`. It does not invoke search, Jev or code generation. The request uses the same CapabilityExecutor, authorization, schema validation, secret leases, retry rules and audit as Code Mode. A fixed composite operation may use a reviewed adapter or immutable program. Distributed placement changes latency, not security semantics.

### 5.5. External ingress

External MCP access is an opt-in deployment profile. It accepts credentials intended for that resource and exposes only operations permitted by its network policy. The edge forwards admitted work over the private network. It never reveals internal routes. An identity allowed to call a `mesh_only` capability internally does not gain external access merely by presenting the same identity at the edge.

## 6. Public execution interfaces

The current MCP profile `custodium.mcp/2` exposes exactly three tools. Unknown modes and unrelated fields are rejected. The runnable profile is described in [Run the portable gateway](../how-to/run-the-gateway.md).

| Tool | Purpose |
|---|---|
| `custodium.search` | Search authorized projects, operation contracts and registered reusable programs |
| `custodium.describe` | Return the current authorized contract of a selected candidate |
| `custodium.execute` | Run/reuse registered programs or perform admitted typed direct calls; inspect status, resume or cancel an existing invocation |

The architecture also defines typed service invocation and restricted control APIs. Specific proposed REST routes elsewhere in this design are not a claim that every route is implemented by 0.3.2. An outcome-resolver extension must use an explicitly versioned registered operation/program or internal port through these same tools. It must not silently add fields to CapabilityRequest v1 or invent an unadvertised execute mode.

`resume` cannot approve its own operation or enlarge a mandate. `cancel` does not promise rollback. Status and artifact access require current authorization, not possession of an identifier. Administrative registry, provider, policy and approval operations use separate restricted APIs.

REST, MCP and SDK adapters converge before admission. Transport authorization is evaluated before JSON-RPC execution. Invalid credentials produce HTTP 401; insufficient transport scopes produce HTTP 403. A nested operation denial is a typed operation error with an audit record. Safe errors must not include raw provider responses, credential material or internal addresses.

## 7. Canonical records

Machine-readable contracts in `specifications/` use JSON Schema draft 2020-12. Their revisions are explicit and must remain consistent with the documents.

| Record | Required meaning |
|---|---|
| `OperationDescriptor` | Stable capability ID, project/purpose/tags, operation version, schema digests, adapter digest, effect/risk/data/network classes and idempotency |
| `CapabilityRequest` | Capability/version/schema binding, input/resource, task/mandate, environment, idempotency and correlation; server establishes principal/actor |
| `AuthorizedCandidateSet` | Authorized candidate snapshot, catalogue/policy revision, scope binding, expiry and verifiable server identity |
| `ProgramManifest` | Content digest, parameters, declared dependency closure, runtime revisions, provenance, checks, reuse class and lifetime |
| `SecretLeaseRef` | Opaque reference bound to executor audience, operation, secret slot, lifetime and use budget |
| `AuthorizationDecision` | Decision, constraints, obligations, validity, policy revision and auditable reason |
| `ExecutionReceipt` | Observed operations, version and authority references, effect state, usage and safe result references |
| `InvalidationEvent` | Revocation/change scope, revisions, ordered identity and application acknowledgment |

Caller-supplied identity, assurance, provider locator or executor digest is never trusted as authority. A mismatch with the verified context is rejected. Public identifiers are logical names and opaque references, not deployment addresses or secret values.

## 8. Cache and model requirements

Catalogue caches, retrieval results, routing decisions, source/compiled programs, read results and durable replay are separate stores with different retention and correctness rules. Cache hits cannot bypass current authorization, dependency checks or result-release policy. Any incompatible dependency change, expiry, revocation or blocked runtime invalidates execution eligibility regardless of TTL.

The existing Model Connector integration uses `POST /v1/decisions`, registered templates, no inline question or criteria, 2–32 choices, a state size of at most 18,000 characters, and shadow/action-none behavior until promotion. These are integration constraints to verify during delivery. Routing templates and candidate-set binding must be registered before the Jev fallback can run. Custodium must not introduce a parallel direct TypeSafe adapter to evade this contract. Large candidate sets are reduced by retrieval and structured filtering, not truncated arbitrarily to fit a classifier.

## 9. Security invariants

Each agent has its own Auth Arcana identity and credential. A transport credential provider attaches it outside the model context. Custodium applies deny-by-default at discovery, execution, lease use, resume and result release. Network presence, a project name, a task ID and a valid schema are not authorization.

Generated code receives no credentials, unrestricted network, host filesystem, process spawning, package installation or arbitrary dynamic import. Trusted fixed-function adapters use only necessary credentials. Agent-facing `get_secret`, raw reveal, unrestricted shell and provider passthrough are absent. A separately governed operator-only reveal workflow, if implemented later, does not extend the agent interface.

The MVP also requires host-owned whole-run information-flow control. Once a program observes protected input or output, the host conservatively applies the joined classification and all source release constraints to subsequent calls, outputs, logs, errors and artifacts. Code cannot remove that state by transforming values or choosing different object labels. A separately admitted trusted declassification operation is required for a lower-class release; otherwise confidential-read/external-send composition is denied.

Private transport uses authenticated encrypted channels. Actual addresses, certificates, provider locators and installation identifiers remain private configuration. Security decisions and threat boundaries are specified in [Security and access](03-security-and-access.md).

## 10. Reliability and delivery

Execution and approval state survive process restart and ownership transfer. A mutation timeout after dispatch becomes `UNKNOWN` until target readback or reconciliation resolves it. It is not automatically retried. Idempotency is scoped by tenant, environment and immutable resolved target/account binding, with operation and applicable identity semantics. The stored intent fingerprint binds the contract, resource and arguments; reusing a key for changed intent is a conflict, not a new effect. Exactly-once behavior is not claimed without a corresponding target guarantee. A concrete target-side fence or durable dispatch-permit drain protocol protects controlled contract cutovers; a final in-process version check alone is insufficient.

Mandatory identity, policy, registry freshness, lease and durable audit failures close admission for new effects. Approved read-only cache behavior is explicit and bounded. Revocation stops subsequent use but does not erase already applied effects.

The [mailbox v1.1 pilot](11-universal-mailbox-pilot.md) amends the original read-only-first sequence and includes bounded send/reply with recovery. The [current twelve-package roadmap](15-current-roadmap.md) adds standard program libraries, outcome resolution, knowledge integration and measured learning. Do not delay the existing narrow pilot behind unrelated research. Every live migration needs an owner, applicable negative checks, cutover evidence and rollback. Optional classification and external ingress remain separately admitted. See [delivery plan](07-delivery-plan.md) and [acceptance](08-acceptance.md).

Measure latency overhead separately from target latency, availability by effect class, revocation and invalidation delay, retrieval quality, program reuse, model context size, total cost, independently accepted outcomes, UNKNOWN states and duplicate effects. Public documentation and the ecosystem card must state actual readiness. All published code, configuration examples and fixtures must be free of operational secrets and private deployment details.

## 11. References

Primary sources checked on 2026-12-01: [Cloudflare Code Mode](https://developers.cloudflare.com/agents/tools/codemode/), [Code Mode MCP server](https://developers.cloudflare.com/agents/model-context-protocol/guides/build-codemode-mcp-server/), [Code Mode API reference](https://developers.cloudflare.com/agents/tools/codemode/api-reference/), and [MCP Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization). These establish the external pattern and protocol, not deployed Custodium behavior. See [Sources](09-sources.md) for the evidence register.
