# Caches, program reuse, and targeted invalidation

**Status:** proposed implementation contract, 2026-12-01. Numeric lifetimes in this document are configurable starting values, not claims about a deployed service.

Related documents: [technical specification](01-technical-specification.md), [architecture](02-architecture.md), [security](03-security-and-access.md), [retrieval and classification](05-classification.md), [inventory](06-integration-inventory.md), [delivery plan](07-delivery-plan.md), [acceptance](08-acceptance.md), and [Scrutator integration](10-scrutator-integration.md).

## 1. Required behavior

Custodium reuses a suitable approved program without generating it again. An API change invalidates programs that depend on the affected contract while unrelated projects retain their programs. Expiry, revocation, environment restrictions, removed operations, and semantic changes apply equally to discovery, cache hits, direct program IDs, and resumed execution.

Three mechanisms have different responsibilities:

- **Code reuse:** run the same parameterized program with new authorized inputs.
- **Result reuse:** return previously obtained data without another upstream read.
- **Effect deduplication:** determine whether a particular business action already happened or has an unresolved outcome.

A shared Redis entry, one TTL, or similar request wording cannot implement all three. Stale code returns `PROGRAM_STALE`; an unresolved dispatched action returns `EFFECT_UNKNOWN`. Neither response permits retrying a write automatically.

## 2. Storage classes and proposed lifetimes

| Class | Contents and key scope | Initial configurable lifetime | Mandatory restriction |
|---|---|---|---|
| Authoritative catalog | Immutable project, service, operation, and schema revisions; current pointers | No TTL for current records; separate history retention | Authority for contract freshness; never replaced by a search index |
| Catalog view cache | Filtered metadata, tenant, audience, environment, disclosure policy | 60 seconds | Does not grant authority; dispatch checks current catalog state |
| Discovery/retrieval cache | Method and program candidates, retrieval evidence, index/model revisions | 60 seconds; no-match 15 seconds | Recheck permissions, eligibility, and manifests on every hit |
| Classification cache | Optional Jev advice, probabilities, template/model version, authorized candidate digest | 15 minutes; abstention 30 seconds | Advice only; never an authorization decision |
| Program registry | Immutable source and manifest with dependencies | Reuse eligibility after approval: 7 days; explicitly approved maintained templates: 30 days | Reads do not extend expiry; renewal requires new validation evidence |
| Compilation cache | Compiled source for an exact runtime | 24 hours, bounded by program expiry | Runtime, SDK, and adapter digests are checked even on a compilation hit |
| Result cache | Explicitly reusable read results | Disabled by default; opt-in 30 seconds, at most 5 minutes without an additional contract | Tenant, resources, environment, projection, and field policy are part of scope |
| Authentication/authorization cache | Verified identity and policy information | Allow cache disabled; deny up to 5 seconds; identity up to 30 seconds within token validity | Revocation and current policy still apply; unavailable policy never becomes allow |
| Credential lease cache | Opaque restricted lease and credential generation | At most 5 minutes, bounded by the underlying credential | Secret bytes do not enter general caches; lease revocation is independent of source |
| Idempotency ledger | Business action key, argument digest, effect state, receipt | At least 7 days and no shorter than the adapter's retry/reconciliation window | Durable storage; unresolved outcomes are not removed by ordinary TTL |
| Durable execution journal | Steps, checkpoints, approvals, dispatch records, receipts | Active/unresolved entries retained; terminal entries initially 30 days | Restart cannot forget a dispatched write or required approval |

Proposed source retention is 30 days after eligibility ends; minimal tombstones initially remain for 365 days. Data classification and applicable deletion requirements may shorten payload retention. Audit retention, backup deletion, and evidence retention have their own policies. Retaining a journal entry does not require retaining its complete input or output.

## 3. Immutable program manifests

A program is a function of explicit arguments and an authorized capability context. Source must not contain credentials, deployment endpoint addresses, user-specific identifiers, captured API responses, or hidden values from a previous request. Such values arrive as typed inputs or are resolved by trusted adapters.

The manifest includes the following:

| Group | Required information |
|---|---|
| Identity | `program_id`, `revision`, canonical `code_digest`, language/version |
| Contract | Input/output schemas, intent description, environment and resource constraints |
| API dependencies | Project/service/operation IDs, environment, immutable target binding ID, operation version, contract digest, schema digest, semantic revision, adapter digest, project and operation epochs |
| Program dependencies | Program ID, revision, and manifest digest for every invoked subprogram |
| Closure | `dependency_closure_digest` and derived `project_ids` |
| Execution | `runtime_digest`, `sdk_digest`, risk class, resource limits |
| Provenance | Creator, validation procedure, generator revision if applicable, `evidence_refs` |
| Eligibility | `created_at`, `expires_at`, state, current approval evidence; `eligibility.environment`, `target_binding_ids`, and `resource_constraints` |
| Visibility and data | `tenant_binding`; `eligibility.disclosure` binds metadata/source audiences and result policy; `eligibility.data_constraints` binds maximum classification and permitted sinks |

An immutable manifest admission binds exactly one environment. Generic source may share the same `code_digest` across TEST and PROD, but each environment needs a separate manifest admission with its own target bindings and approval evidence. Every API dependency carries that environment and an opaque `target_binding_id` identifying the immutable resolved target/account scope. A mutable endpoint alias or whichever credential happens to be available cannot redefine that binding. Neither the manifest nor its public examples contain provider credentials.

Resource constraints bind an operation and target to an immutable `{ref, digest}` constraint record. Metadata audience, source audience, result policy, and permitted sinks use the same verified reference pattern. The executor resolves these records, verifies their digests, and intersects their limits with live policy; manifest declarations never grant authority. Discovering a program's metadata or being allowed to execute it does not itself authorize downloading its source. All references are nonsecret logical IDs, not URLs, secret paths, or provider locators.

Illustrative fragment; the repository schema defines the complete representation:

```json
{
  "program_id": "prg_example_task_summary",
  "revision": "1",
  "code_digest": "sha256:<canonical-source-digest>",
  "expires_at": "2026-12-08T00:00:00Z",
  "runtime_digest": "sha256:<runtime-image-digest>",
  "sdk_digest": "sha256:<capability-sdk-digest>",
  "eligibility": {
    "environment": "test",
    "target_binding_ids": ["binding_example_tasks_test"],
    "resource_constraints": [{
      "operation_id": "tasks.list",
      "target_binding_id": "binding_example_tasks_test",
      "constraint": {
        "ref": "constraint_example_tasks",
        "digest": "sha256:<resource-constraint-digest>"
      }
    }],
    "disclosure": {
      "metadata_audience": {
        "ref": "audience_example_metadata",
        "digest": "sha256:<metadata-audience-digest>"
      },
      "source_audience": {
        "ref": "audience_example_source",
        "digest": "sha256:<source-audience-digest>"
      },
      "result_policy": {
        "ref": "policy_example_result",
        "digest": "sha256:<result-policy-digest>"
      }
    },
    "data_constraints": {
      "max_classification": "internal",
      "permitted_sinks": {
        "ref": "sinkset_example",
        "digest": "sha256:<permitted-sinks-digest>"
      }
    }
  },
  "api_dependencies": [{
    "project_id": "example-tasks",
    "service_id": "tasks",
    "operation_id": "tasks.list",
    "environment": "test",
    "target_binding_id": "binding_example_tasks_test",
    "operation_version": "3",
    "contract_digest": "sha256:<complete-operation-contract-digest>",
    "semantic_revision": "2",
    "schema_digest": "sha256:<operation-schema-digest>",
    "adapter_digest": "sha256:<adapter-digest>",
    "project_epoch": 4,
    "operation_epoch": 17
  }],
  "program_dependencies": [],
  "dependency_closure_digest": "sha256:<dependency-closure-digest>",
  "project_ids": ["example-tasks"],
  "state": "approved"
}
```

Operation version identifies the published interface; `contract_digest` pins the complete operation descriptor, including its environment, immutable target binding, and declared execution constraints; schema digest identifies its exact input/output structure. Semantic revision captures changed meaning despite unchanged structure. Changed units, default filters, pagination semantics, and account-selection behavior can require a semantic revision. Matching JSON Schema alone is insufficient.

States are `draft → validated → approved`, followed by `stale`, `revoked`, `expired`, or `tombstoned`. Only approved programs are reusable, subject to current checks. Validation does not imply approval. Revalidation or renewed approval creates fresh evidence without rewriting the historical record. Content-addressed source may remain unchanged.

## 4. Explicit and transitive dependencies

Static validation extracts capability calls and compares them with the manifest. The executor checks each actual operation ID again. Static analysis alone is insufficient because source may construct an operation name from an input.

The first release supports an explicit finite operation list and a complete dependency closure. A dynamic choice among operations already enumerated in that list is permitted only after current authorization of the selected operation. Calling an operation outside the list is rejected before dispatch.

A later bounded wildcard requires a versioned schema extension: an operation-set dependency tied to one project, environment, and published snapshot. Any change to that set invalidates the program. This deliberately overinvalidates within that project, without touching unrelated projects. It is a cache dependency, **never a permission wildcard**. Newly added operations do not become executable without an updated manifest and current policy.

Closure includes invoked subprograms and declared adapter dependencies that affect the contract. A helper is either pure computation without I/O or a versioned subprogram with disclosed dependencies. Undeclared downstream I/O cannot hide inside a helper. Unbounded dynamic discovery and recursive program execution are rejected until a separate bounded contract exists.

Clients need not depend on every internal implementation detail of a service. The dependency boundary is its published contract plus explicitly relevant transitive contracts. Otherwise an internal refactor would unnecessarily invalidate every client.

## 5. Cache keys and reuse boundaries

Program identity depends on source, typed contract, dependency closure, and execution requirements. The original natural-language wording does not define program identity: different requests may reuse the same program with different parameters.

The retrieval key includes:

```text
tenant + audience + environment + disclosure_scope_digest
+ canonical_query_and_relevant_context
+ authorized_catalog_digest + program_registry_revision
+ index_revision + embedding_revision + reranker_revision
+ retrieval_policy_revision + taxonomy_revision
```

Retrieval entries retain `unique`, `ambiguous`, or `no_match`, candidate IDs, manifest/dependency snapshots, and intent-match evidence. ANN top-1 or high cosine similarity alone is not proof of uniqueness. Source provenance, index revision, and validation status remain observable.

Result keys additionally bind canonical arguments, resource scope, relevant data versions, output projection, and field disclosure policy. Two callers with the same request body cannot share a result merely because they used the same endpoint.

A shared program library requires validation that source contains no tenant-specific literals. Shared source does not imply shared results, credentials, or permissions. Another tenant evaluates the same program under its own current policy.

## 6. Epochs and targeted invalidation

The authoritative catalog maintains monotonic epochs scoped to environment/project and environment/project/service/operation. Epochs never decrease, including during rollback.

- A change to one operation advances its operation epoch and publishes a new revision.
- A project-wide revocation or an unknown change radius advances the project epoch.
- An ordinary leaf-operation update does not advance the project epoch; doing so would defeat precise invalidation.
- A program depending on two projects becomes stale if either relevant dependency changes. Programs depending on neither remain eligible.

A reverse dependency index maps dependency identities and revisions to programs, compiled artifacts, retrieval/classification entries, and applicable result entries. This index accelerates cleanup; it is not execution authority. Missing reverse-index entries must not permit stale execution.

Publication is transactional: the new contract snapshot, current pointer, epoch, and an outbox event commit together. A consumer then updates caches and Scrutator. Delivery is idempotent: consumers retain the maximum observed epoch. Duplicate, delayed, or reordered events cannot restore an older revision.

For example, changing `example-tasks/tasks.list` invalidates programs using that operation and their derived artifacts. A program using only `example-notes/notes.read` remains eligible. An explicit project-wide invalidation affects all programs depending on example-tasks, including cross-project programs, but leaves independent example-notes programs intact.

Invalidation events identify the tenant/environment, target project/service/operation/program, new epoch, and reason. They contain no credential reference or secret payload.

## 7. Checks immediately before dispatch

On initial execution, every cache hit, every resume, and before **each** outgoing capability call, the executor checks:

1. The program exists, is approved, and has not reached `expires_at` according to server time.
2. Source and manifest digests match; runtime, SDK, and adapter revisions remain permitted.
3. Current dependency epochs, complete contract digests, and schema/semantic revisions match the manifest.
4. The target is not frozen; the requested environment, resolved target/account binding, and resource constraints match the immutable admission and API dependency.
5. Current identity, delegation, tenant/resource constraints, and policy authorize the concrete arguments.
6. Any required approval is current and bound to this action.
7. The idempotency ledger permits dispatch and the credential lease is valid.

Direct `program_id` execution follows the same path. An expired URL, digest, compiled artifact, or checkpoint cannot bypass revocation. A resume reevaluates the remaining actions.

Freshness comes from the authoritative admission source, not an asynchronous Scrutator copy. A transactional database check is an acceptable initial implementation. Later optimization must preserve the same guarantee. If current admission state is unavailable, new dispatch stops; old cached allow decisions do not substitute for it.

An adapter checking a fence before send does not, by itself, close the check-to-send race: its worker can pause after the check. Every mutable adapter must declare and implement one of the following protocols, consistent with [Architecture, section 3.1](02-architecture.md#31-effect-fences-and-contract-cutover):

- **Target-side effect fence:** the target validates the required contract/version and execution fence atomically with effect application. A stale or revoked fence is rejected even if a previously paused worker sends later.
- **Durable dispatch permits and drain:** a permit is durably registered before execution can yield or send. Freeze serializes with permit issuance and stops new permits. Every issued permit remains in the drain set, including reserved, paused, unsent, dispatched, and unresolved permits, until completion or acknowledged cancellation. Cancellation acknowledgment must establish that the unique sender cannot later transmit under that permit. A cancellation request, lease expiry, lost process, or the coordinator's belief that a step is unsent is not such an acknowledgment.

Under the permit protocol, an incompatible deployment waits until the affected drain set is resolved or preserves the old API behind an explicitly supported version route. Removing a permit requires durable evidence; marking it cancelled locally is insufficient. If an independent hard fence is used to terminate a lost sender, the deployment must also establish target/transport drain before removing its permit. Requests that may already have reached the target remain unresolved until reconciled. No protocol revokes an external effect that has already occurred.

Outbox events improve propagation speed. A lost event cannot admit a new permit against an obsolete locally published catalog revision; already issued permits remain subject to the effect-fence or drain protocol above. Providers without target fencing or a controlled version-cutover contract cannot offer the same guarantee against unannounced remote semantic changes. Custodium must state that limitation, pin supported versions where possible, detect contract failures, block further affected dispatch after detection, and reconcile uncertain effects rather than claim that a local check prevented the remote change.

## 8. API changes: freeze, drain, publish, unfreeze

An incompatible update follows this procedure:

1. Freeze the affected operation, service, or project and deny new dispatch permits.
2. Enumerate every issued permit, including paused or apparently unsent workers, as well as in-flight and waiting executions. Allow old requests to finish only while their contract remains supported.
3. Request cancellation of steps not yet sent, but retain their permits until cancellation is acknowledged with a guarantee against later send. Record outcomes or UNKNOWN for potentially dispatched steps. Cancellation is not rollback.
4. Resolve the old permit drain set or enforce a target-side effect fence; otherwise wait or preserve the old version route. Only then make an incompatible cutover, verify the new API, and publish contract revisions, epochs, and outbox records atomically.
5. Revalidate or regenerate necessary programs and refresh derived indexes.
6. Unfreeze after required checks. Empty optimization caches do not block recovery when the authoritative execution path works.

Compatible version addition may preserve an explicitly supported older contract until its announced end date. Calls remain pinned to a supported version. Silently replacing semantics under an unchanged operation identity is prohibited.

Rollback publishes another revision and a new epoch; it does not automatically revive old programs. An unexpected upstream contract change places that operation in a blocked/quarantine condition and dependent programs become stale pending review.

## 9. Permissions and credentials have separate lifecycles

Revocation affects subsequent calls, including nested calls and resumed work. Approved source does not grant rights to its dependencies. A role change can leave a program in the library while removing its visibility and eligibility for a particular caller.

Routine provider-key rotation revokes leases and updates credential bindings. It does not require deleting every program because source contains no provider keys. If rotation also changes account, region, operation coverage, units, or another semantic property, the corresponding adapter/binding revision changes and dependent programs are invalidated.

Neither generated source nor classification advice selects an arbitrary secret identifier. The server resolves the credential from principal, operation, environment, account scope, and policy. A cached OAuth token cannot outlive the restrictions of its grant.

## 10. Results, side effects, and unknown outcomes

Result caching applies only to declared reads. It cannot hide a write, payment, message, resource creation, or a nominal GET that actually has effects. The operation contract, rather than the HTTP verb, determines eligibility.

Cacheable reads declare a data-version or update-event dependency, maximum age, and output-field rules. Current authorization remains mandatory before returning cached data. Stale-while-revalidate is possible only for explicitly approved noncritical reads with age disclosure. It is prohibited for writes and authorization decisions.

Idempotency has a stable identity and an immutable request fingerprint. The identity binds tenant, environment, immutable resolved target/account binding, business action key and operation. The fingerprint binds resource and relevant arguments. Record the resolved binding when the action is reserved; a mutable account alias cannot later redirect its retry. Principal or delegation identity enters the deduplication identity only when it changes the business meaning of the effect. Current caller authorization and result disclosure are always checked independently, including when a receipt already exists.

The record also binds the canonical relevant payload and contract/semantic constraints, including operation/schema or semantic revisions that affect the action's meaning. Reusing an identity with changed resource, payload or relevant semantics returns an idempotency conflict; it must not silently create another effect or return an incompatible old receipt. An existing execution cannot be retargeted. A deliberately new request in a different environment/account occupies a separate namespace. The fingerprint is compared against the existing identity rather than appended to a key in a way that turns every payload change into a fresh action. An intentionally repeated action needs an explicit new business action key. Equal arguments alone do not prove duplication, and routine credential rotation within the same immutable account binding does not create a new business action.

Effect states are `reserved → dispatched → succeeded/failed/unknown`. A timeout after dispatch produces unknown. The adapter reconciles using provider receipts/status, read-after-write, or an explicitly defined review path. It does not resend “just in case.” A crash after send but before receipt persistence is also unresolved until evidence determines the outcome.

Multi-step journals use stable step IDs and effect keys. Resume continues from verified checkpoints with current authority. Per-step idempotency does not create a distributed transaction across providers. Compensations are explicit actions with their own authorization.

## 11. Tombstones, deletion, and retention

Revocation first creates a disabled/tombstoned record, then removes source, compiled forms, and derived search entries. A surviving cache copy cannot become eligible during deletion.

A tombstone contains minimal identity, revision, revocation time, and reason, not the complete request or result. A hash of personal data is not automatically anonymous. Required data deletion covers payload blobs, result/classification caches, embeddings, and backups according to the applicable policy; only justified minimal evidence remains.

Retention is not eligibility. An artifact retained for audit can be prohibited from execution. Conversely, deleting its cached bytes does not undo an external action already dispatched.

## 12. Metrics and acceptance scenarios

Measure program hits, compilation hits, result hits, and effect deduplication separately. Also measure retrieval resolved without Jev/LLM, rejected stale hits, outbox/index lag, UNKNOWN counts, drain duration, approval age, and project-level cost.

Acceptance must demonstrate:

- One changed operation invalidates its dependency set while unrelated projects continue.
- Missing, delayed, duplicate, and reordered events cannot admit stale dispatch.
- Expired IDs, compilation hits, and resume cannot bypass revocation.
- Dynamic selection cannot escape its explicit operation set.
- A worker paused after its last local check cannot cross an incompatible cutover: the target rejects its fence, or its permit keeps the old contract in the drain set until completion or acknowledged cancellation.
- Key rotation revokes leases without clearing unrelated code.
- Permission changes block both execution hits and cached-result disclosure.
- Write timeouts create UNKNOWN without duplicate effects; idempotency keeps environments and immutable target accounts distinct and rejects conflicting payload or semantic reuse.
- Similarity-based reuse preserves tenant, resource, intent, and TEST/PROD.
- Payload deletion removes derived search data without retaining the payload in tombstones.

The [acceptance specification](08-acceptance.md) defines release evidence. TTL tuning never substitutes for current authorization, version fences, or a durable effect ledger.
