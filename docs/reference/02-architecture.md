# Custodium Arcana: architecture

Version: 0.1. Date: 2026-12-01. Status: target architecture. The components and flows below are implementation requirements, not a statement that they are already deployed.

## 1. Architectural decisions

Custodium exposes a small discovery and execution surface while retaining fine-grained enforcement behind it. Every nested call reaches the same CapabilityExecutor as a typed service invocation. Discovery optimizes what a caller sees; it does not control what the caller is allowed to do. Current registry, authorization and runtime checks decide execution eligibility.

The design separates a control plane, execution nodes, an untrusted program sandbox, a secret plane and derived retrieval indices. A control-plane outage must not turn an execution node into an autonomous issuer of authority. A sandbox escape must not automatically reveal the secret provider because the sandbox has neither its bindings nor its credentials. An index compromise must not authorize an operation because indexed text is never an access decision.

Existing Auth Arcana, Scrutator, Model Connector, task and verification contracts are reused. Custodium adds the product boundary and orchestration needed to connect them. It does not create independent replacements for those services merely to make the gateway self-contained.

## 2. Component topology

```mermaid
flowchart TB
    Agent["Agent or typed service client"] --> Ingress["Private ingress or optional edge"]
    Ingress --> Admission["Admission and verified context"]
    Admission --> Discover["Authorized discovery"]
    Admission --> Executor["CapabilityExecutor"]
    Discover --> Search["Scrutator derived indices"]
    Discover --> Classifier["Optional Model Connector decision"]
    Discover --> Registry["Current registry and policy"]
    Executor --> Registry
    Executor --> Sandbox["Untrusted program sandbox"]
    Sandbox --> Dispatcher["Mediated capability calls"]
    Dispatcher --> Adapter["Trusted fixed-function adapter"]
    Adapter --> Secrets["Secret lease resolver"]
    Adapter --> Target["Private target or controlled provider egress"]
    Executor --> Journal["Durable journal and receipts"]
    Dispatcher --> Journal
```

The diagram is logical. The dispatcher is an execution-boundary component, not an unrestricted network proxy. The secret resolver and audit journal are not exposed to the sandbox. A direct typed invocation uses the admission-to-executor path without creating a program sandbox.

### 2.1. Ingress and transport adapters

The private profile accepts authenticated workload requests on the private mesh. The optional external profile terminates public transport at an edge that applies audience, origin, rate, size and network-class restrictions. Both produce the same internal request context. Internal target routes stay behind the edge and never appear in discovery metadata.

MCP, REST and SDK adapters normalize requests into internal contracts. They do not maintain divergent policies. Tool modes are described in [Technical specification](01-technical-specification.md). Compatibility with a particular MCP SDK and protocol revision is pinned and tested; an SDK upgrade is not assumed compatible because its exported function has the same name.

### 2.2. Registry and control plane

The registry contains versioned operation descriptors, schema digests, adapter manifests, program manifests and their dependency relationships. Administrative registration validates ownership and provenance, normalizes schemas, rejects unresolved or unbounded references, and creates a new immutable revision. Free-text descriptions are untrusted data, including when supplied by a legitimate provider.

A descriptor declares effect class, allowed resources, network profile, required secret slots, idempotency behavior and output classification. The registry never embeds raw secret values or actual private routes in model-visible metadata. Route bindings are private operational configuration managed separately from the public logical contract.

Publishing a new revision emits an ordered invalidation event and a derived-index update. The current execution epoch changes before new work can use an incompatible old revision. A pending Scrutator reindex does not keep the old operation executable. The invalidation contract is specified in [Cache and invalidation](04-cache-and-invalidation.md).

### 2.3. Retrieval plane

Scrutator indexes two first-class document kinds: operation descriptors and approved reusable programs. Its lexical, vector, graph and hybrid retrieval supplies candidates and evidence. Index material is metadata approved for that scope; raw secret values, credentials and unrestricted execution logs are excluded. Program documents contain sanitized intent, inputs, outputs, effect summary and dependency metadata rather than user data captured from an earlier run.

The query coordinator binds discovery results to the verified caller context. Exact IDs and aliases take the deterministic path. Retrieved candidates are checked against the current registry, access scope, action semantics, environment and dependency guards. A sufficiently supported unique program or method returns immediately. A paid classifier is considered only when calibrated retrieval rules abstain and policy permits additional model processing. Only that fallback needs the template-bound `AuthorizedCandidateSet` used by the classification adapter.

The result records `program_match`, `method_only`, `ambiguous` or `no_match`; boundary failures additionally use `denied` or `unavailable`. It records the route `exact`, `retrieval`, `retrieval_with_classifier` or `none`. These outcomes are different from execution authorization. An index outage can fall back to current exact lookup; it must not silently treat stale vector results as current truth.

A versioned outcome-resolver extension also resolves authorized skills, blueprints and current data references. Their owners remain authoritative; source contents and data-release rights are checked separately from index visibility. An unavailable result and a missing method are different gaps. See [outcome resolution](13-outcome-resolver.md) for conditional workers, durable pending results and learning.

### 2.4. Classification adapter

The existing Model Connector decision API is the only Jev route. The adapter supplies a registered template reference, sanitized bounded state and an `AuthorizedCandidateSet` binding. The server verifies that returned choices belong to that set and that the set remains current. Invalid, stale or ambiguous output leads to abstention, deterministic fallback or caller clarification.

The deployment starts in shadow mode with no action effect. Template registration, data policy, evaluation and promotion are prerequisites for live use. Classifier unavailability must not block already-known authorized typed invocations or valid exact matches. See [Classification](05-classification.md) for model-specific constraints and [Scrutator integration](10-scrutator-integration.md) for retrieval ownership.

### 2.5. CapabilityExecutor and dispatcher

CapabilityExecutor is the common mediation point. It consumes a validated request or program, establishes durable execution ownership, enforces task mandate and budgets, then dispatches authorized work. Each nested operation is treated as a fresh application call with the original subject and delegated actor, not as an unrestricted action by the gateway service account.

The dispatcher resolves logical operation IDs against the manifest and current registry. It rejects undeclared operations, incompatible versions, altered schema digests, forbidden argument shapes and exceeded budgets. An adapter route cannot be overridden by code. Operation retries, fan-out and recursion counts consume explicit budgets; a loop inside one Code Mode call is not free of rate limits.

## 3. Canonical invocation

The external `CapabilityRequest` contains `schema_version`, `request_id`, `operation_id`, `operation_version`, `contract_digest`, `context`, `input`, `mandate_ref`, optional `idempotency_key`, and `trace_id`. The context identifies the intended project, environment and purpose, with an optional task reference. Principal, actor and tenant authority are established by the transport and delegation resolver. A client cannot make them authoritative by including extra JSON fields.

`contract_digest` binds the full execution-relevant operation contract, including schemas, semantic revision, adapter and effect/security properties. It is distinct from `schema_digest`, which covers input/output/error schemas only. The canonical field list and encoding are pinned with producer conformance fixtures; see the [schema semantics](../../specifications/README.md). Runtime epochs and authorization are checked independently of both hashes.

Admission performs the following ordered work:

1. Verify the credential, issuer, audience, lifetime and relevant workload or external-connection assurance.
2. Derive the effective subject, actor, tenant and allowed environment; validate delegated authority and mandate binding.
3. Validate request schema, bounds and version references. Resolve the operation from the current registry.
4. Check network, resource, action, data and budget obligations. Obtain a current authorization decision.
5. Reserve idempotency and durable execution identity. Record the intended operation before allowing an effect.
6. At dispatch, recheck relevant policy/registry fencing values and target preconditions; acquire a target-validated fence or a durable dispatch permit under the drain protocol below, and a restricted secret lease only if required.
7. Execute the pinned adapter over the private route or approved egress path.
8. Record the observed outcome, perform required readback/verification, and release only currently authorized output.

The decision and dispatch checks close different races. A valid decision at admission may expire before a queued call starts. A valid call may complete after the caller loses data-read permission. Therefore result release is a separate check; it may withhold content while retaining the true effect state in audit.

### 3.1. Effect fences and contract cutover

A version check immediately before an adapter call is not a sufficient effect fence: the worker can pause after that check and send an old request after the API changes. Every controlled mutation boundary must implement one of two concrete protocols.

The preferred protocol is target-side fencing. The request carries the expected contract/operation epoch and applicable ownership/resource preconditions. The target validates the fence atomically with applying the effect, rejecting a stale request even if it arrived late. A check at an earlier gateway hop does not satisfy this requirement.

Where the target cannot check epochs, the gateway issues a durable dispatch permit. Issuance atomically verifies the current epoch and adds the permit to the active drain set for its immutable target binding and operation contract. The trusted adapter must hold that permit across the final check and every point from which an outbound request can still be sent. A worker paused after its last check but before its send remains in flight. A permit is not removed merely because its worker lease or wall-time budget expired.

A controlled breaking rollout first freezes new permits, then drains every old permit. A permit leaves the set only after verified terminal adapter completion proving no later send remains, together with a known effect outcome or a target-side drain acknowledgment, or a cancellation acknowledgment proving that neither the adapter nor the target can still send or apply the old request. Completing a socket write alone is insufficient while the target may still apply the request. An uncertain outbound effect remains `UNKNOWN` and requires reconciliation. Killing a worker on a bounded timer is not cancellation evidence: already queued network work or remote work may survive it. The rollout cannot activate the incompatible contract or unfreeze new-epoch traffic while an unresolved old permit could still act. It must remain frozen or establish an independently verified hard fence and target drain before releasing that permit.

For third-party APIs without a target fence, serialize all known contract/binding rollouts through this protocol and pin supported versions where available. An unannounced remote semantic change cannot be absolutely prevented by local checks. Detectable request/response incompatibility must fail closed and trigger invalidation/reconciliation; the adapter's documented residual risk must not be described as a guarantee against invisible upstream changes.

## 4. Code Mode and programs

The proposed resolver delegates missing-method research or development only when no suitable admitted method covers the requested outcome. The caller never executes unreviewed source; a scoped worker's candidate must pass admission before execution. A program is content-addressed and parameterized. Its manifest pins operation dependencies and compatible runtime/adapter contracts. The host exposes a constrained namespace such as:

```javascript
async function main(input, capabilities) {
  const tasks = await capabilities.invoke('demo.tasks.list', {
    state: input.state
  });
  return tasks.map(({ id, title }) => ({ id, title }));
}
```

This is a synthetic interface example, not a credential-bearing SDK client. The submitted manifest supplies the pinned dependencies. The host binds identity and chooses adapters. There is no URL, provider key or credential-selection option in the generated call.

Program admission includes source-size and syntax checks, dependency validation, restricted import rules and a declared output contract. These checks do not prove harmlessness. The runtime still mediates every invocation and bounds computation and output. Only pinned, reviewed modules may be available; internet package installation and dynamic loading of arbitrary source are forbidden.

Program states are `draft`, `validated`, `approved`, `stale`, `revoked`, `expired` and `tombstoned`. State transitions preserve provenance and reason. `approved` means eligible for a defined reuse scope, not permission to call arbitrary resources. Shared promotion requires test and review evidence; private task-local code can have a narrower admission profile. A revoked digest cannot be revived by renaming it.

The source cache, compiled-code cache and result cache are separate. A compiled artifact is keyed by source and runtime contract. A result cache is keyed by data and access semantics. The execution journal exists to recover one execution and is not a cross-user response cache. These distinctions prevent an apparently valid code cache from replaying someone else's private data.

## 5. Sandbox and trusted adapters

The sandbox is an untrusted workload. It has no host mounts, process execution, credential environment, unrestricted sockets or direct access to secret/audit stores. A bounded RPC bridge exposes capability invocation and limited execution utilities. CPU, memory, wall time, nested calls, parallelism and output bytes have independent limits. Exceeding a limit terminates or suspends the run with an explicit state; it does not silently grant more capacity.

Trusted adapters are fixed-function, reviewed components with pinned artifact digests. Their manifests describe supported operations, schemas, secret slots, network destinations, permitted filesystem/process surface, timeouts, idempotency and output handling. A missing adapter creates enablement work. It does not trigger an automatic generic shell or HTTP fallback.

The secret plane resolves an opaque `SecretLeaseRef` only for the designated trusted executor, operation, slot, version, audience and validity window. The sandbox never receives that reference as a usable credential. The trusted adapter obtains only the value needed for its operation and does not expose it through stdout, error objects or response headers. Lease revocation and credential rotation are server-side actions.

### 5.1. Host-owned whole-run taint

The MVP does not rely on labels attached to individual JavaScript objects. Arbitrary code can encode, reconstruct, split or branch on a protected value, creating a new unlabeled string or leaking information through whether it calls a destination. The host therefore owns a conservative monotonic execution taint: the classification join plus the union of provenance and tenant/resource release constraints for every input and result observed by the sandbox. Each source obligation remains applicable; collecting two tenants' data does not grant permission to either tenant to see the other's data.

Before delivering an input, cached response, RPC result, error payload or artifact content to the sandbox, the host raises the run taint. Subsequent capability arguments and destinations, result release, code-generated logs/errors and artifacts are evaluated under that accumulated state, including implicit control-flow influence. Encoding, aggregation, object reconstruction, catching an exception or declaring a lower output label cannot reduce it. Taint updates and sink admission are serialized in the host so concurrent promise completion cannot expose protected bytes before the restriction is installed. Resume restores the durable taint and provenance; restarting a pass does not reset it.

Code-produced diagnostics are buffered or filtered through the same release guard; infrastructure telemetry contains only trusted bounded metadata. A destination must be authorized to receive data under all accumulated source constraints, not just the apparent fields in its arguments. If the required restriction cannot be enforced, the MVP rejects mixed confidential-read/external-send composition. The target does not receive a forbidden call merely because its body was transformed to base64 or the secret influenced only the decision to call it.

Only a separately admitted, reviewed trusted declassification capability can produce a lower-class release under a narrow transformation contract. It validates the protected source and approved destination independently; arbitrary program-supplied output is not accepted as proven sanitized data. It does not clear the original sandbox's taint, because that sandbox still remembers the protected information. A clean continuation may consume the trusted released artifact under its proven provenance. Ordinary copied inputs and program reuse cannot discard source constraints. See [Security and access](03-security-and-access.md) for the release rules and their limits.

Self-hosted execution must use a defensible isolation boundary beyond a JavaScript context. The official [Node.js VM documentation](https://nodejs.org/api/vm.html) rejects `node:vm` as a security mechanism for untrusted code. The official [workerd README](https://github.com/cloudflare/workerd/blob/main/README.md) requires additional secure sandboxing for potentially malicious workloads. These facts constrain implementation selection; this specification does not certify a bare process or a generic container as sufficient. Checked 2026-12-01.

## 6. Durable execution and effect recovery

An execution journal stores the program/input digests, authority references, ownership epoch, operation sequence, normalized arguments or protected references, idempotency information and observed effects. Sensitive payloads remain in scoped stores; general receipts contain only permitted metadata. Execution state must survive ingress retries, worker crashes and node replacement.

The execution state model distinguishes accepted, waiting for approval, running, succeeded, failed, partial, unknown, cancel requested and cancelled. Result availability is separate: a successful effect can have a withheld result. A cancellation can leave an already dispatched effect unresolved. User-facing status must preserve this distinction.

| Failure point | Required treatment |
|---|---|
| Before durable admission | No effect may have been dispatched; a new admission may be attempted |
| After journal reservation, before dispatch | Resume only after ownership and current authorization checks |
| After dispatch with a reliable target receipt | Record the known outcome and recover from that receipt |
| After dispatch without a reliable outcome | Mark `UNKNOWN`; reconcile with the target before retrying a mutation |
| During approval wait | Retain the exact request digest, constraints and expiry; recheck on resume |
| During result delivery | Do not repeat the effect merely because the response was lost |

An idempotency lookup scope includes tenant, environment, immutable resolved target/account binding and operation identity. It also includes effective principal/delegation identity where that changes operation semantics. TEST and production, or two accounts behind the same provider name, must never share a deduplication record merely because the caller supplied the same key. Route resolution is pinned before reservation; a mutable logical alias is insufficient as the target binding.

The record stores a separate intent fingerprint covering operation version and full contract digest, intended action, resolved resource, canonical arguments, relevant task/purpose and any principal/delegation semantics. A repeated key in the same lookup scope returns the existing execution only when that fingerprint matches and current result access is authorized. Changed contract, resource or arguments yield `IDEMPOTENCY_CONFLICT`; the system must not create a new namespace based on the changed contract and silently repeat the effect. A new deliberate intent requires a new key. Current policy is rechecked without treating routine token refresh as a new semantic identity.

Concurrent duplicate submissions converge on one execution record or a defined conflict. Internal deduplication does not guarantee external exactly-once behavior. Targets without usable idempotency require readback or operator recovery after an unknown mutation outcome.

Replay must detect divergence. Operation sequence identity includes the declared operation and argument digest, not only an incrementing counter. Nondeterministic values that affect control flow are recorded or supplied as explicit inputs. Parallel steps require stable logical step IDs; completion order cannot change which prior result belongs to which call. A changed program digest cannot resume an old execution as if it were identical.

Compensation is an explicit target capability with its own authorization and evidence. A rollback request may leave irreversible effects or failed compensations. The journal records each outcome; it must not relabel incomplete compensation as an atomic rollback.

## 7. Avoiding dependency recursion

The public capability plane must not call itself to authenticate, read its registry, issue leases, write audit or retrieve model-routing decisions. These are fixed control dependencies of the implementation. They use separately scoped workload credentials, reviewed destinations and non-generative clients. They cannot accept arbitrary operation IDs, targets or caller-selected provider routes.

For example, an execution node contacts Auth Arcana to verify authority through its control client. That call does not create a new user program requiring another authorization call. Similarly, the Scrutator index service receives descriptor updates through a bounded integration, and the Model Connector classification adapter uses its registered decision endpoint directly as a control dependency. The originating request and cost are still traceable.

Control dependencies have explicit ownership, contracts and failure policies. Application operations of those same services remain registered capabilities for ordinary callers. This preserves ecosystem-wide enforcement without an infinite bootstrap loop or a hidden universal bypass.

## 8. Availability, placement and failover

Stateless ingress nodes may scale horizontally. Durable execution ownership is coordinated through leases and fencing epochs, with one active dispatcher owner per execution or independently identified step. Preventing a stale owner from dispatching after transfer requires the target fence or durable permit/drain protocol in section 3.1; lease expiration alone is insufficient. Registry and revocation propagation is ordered and monitored; nodes outside their allowed freshness window stop accepting relevant work.

Authenticated cached identity keys or policy snapshots may be used only within their declared verification lifetime and revocation policy. There is no unbounded fail-open mode. Effects requiring fresh policy, lease or audit cannot proceed when those dependencies are unavailable. A narrow approved read-only path may use bounded caches, but its availability does not imply permission to create new effects.

Queued work retains the requested immutable contracts. If an API changes while it waits, it fails or requires explicit regeneration/re-admission; it is not silently translated. Restoring a backup invalidates execution-owner leases and derived sessions, reconciles outstanding effects and rebuilds derived indices. Disaster recovery must not replay historical mutations as new work.

Private targets remain private during failover. An execution node cannot repair an unavailable mesh route by discovering a public address. Regional placement and egress policies also apply to telemetry, classification payloads, artifacts and backups, not just the main API response.

## 9. Operational evidence and evolution

Each adapter and execution profile ships with schema conformance, authorization-negative cases, isolation checks, failure recovery cases and measured resource behavior. Required end-to-end evidence includes a current reusable-program fast path, method-only generation by the caller, selective invalidation, concurrent revocation, duplicate submissions, UNKNOWN recovery and result withholding.

Distributed tracing uses correlation identifiers and redacted metadata. It must distinguish gateway overhead, search, optional classification, sandbox compute, target latency and verification. Deployment artifacts, private routes, active provider bindings and real accounts are maintained outside the public repository. Public examples demonstrate contracts without exposing the live topology.

Cloudflare provides useful reference patterns, including separated connectors and execution, but its MCP wrappers and durable runtime have different approval and replay semantics. Adaptation requires conformance tests against this architecture. See the official [Code Mode MCP guide](https://developers.cloudflare.com/agents/model-context-protocol/guides/build-codemode-mcp-server/) and [durable runtime guide](https://developers.cloudflare.com/agents/tools/codemode/durable-runtime/), checked 2026-12-01. Delivery and acceptance gates are defined in [Delivery plan](07-delivery-plan.md) and [Acceptance](08-acceptance.md).
