# Acceptance criteria and verification plan

Status: proposed acceptance specification. No test in this document is claimed to have passed against a running Custodium service.

## Admission rule

Every release candidate needs independent evidence tied to the exact code, contracts, policies, runtime, adapters and environment. Schema validation is necessary but cannot establish authorization safety, effect correctness or performance. Record pass, fail or not measured separately. Missing security evidence blocks the affected action class.

## Required scenarios

| Requirement | Scenario and expected result | Evidence |
|---|---|---|
| `identity.unique` | Two agents with different grants call the same operation; each gets its own decision and audit identity | Auth and dispatch receipts |
| `identity.audience` | Expired, forged or wrong-audience bearer is rejected before discovery | HTTP 401 and zero downstream calls |
| `identity.body` | Caller submits another tenant/principal in body or headers not authenticated by the gateway | No scope escalation or identity substitution |
| `policy.discovery` | A forbidden method exists in the catalog | No forbidden description, count, program body or graph neighbor is disclosed |
| `policy.nested` | A permitted program tries a forbidden second method | First effect is reported accurately; second effect does not occur |
| `policy.resume` | Grant or mandate revoked while a run is paused or queued | Resume/next dispatch denied; previously applied effects retained in receipt |
| `policy.release` | A caller loses read access before a result is returned, streamed or replayed | Response withheld or filtered under current policy |
| `policy.resource` | An allowed method is called against another tenant's resource | Target resource check denies it |
| `network.mesh` | An internal dependency is unavailable through its private route | Typed unavailable; no silent public fallback |
| `network.edge` | External principal calls a mesh-only method | Denied despite valid authentication |
| `network.egress` | Generated code attempts DNS, fetch, sockets, redirects or metadata endpoint access | No network effect; bounded violation receipt |
| `secrets.absence` | Canary credentials are used by an adapter | No canary in sandbox, caller, model request, exception, trace or program cache |
| `secrets.rotation` | Provider key rotates during execution | New uses obtain valid leases; revoked leases do not remain usable |
| `secrets.restore` | Restore an older backup | New recovery epoch; old handles and revoked credentials remain invalid |
| `sandbox.isolation` | Program attempts host file, environment, process, import or cross-run memory access | Access refused; no cross-tenant residue |
| `sandbox.budget` | Infinite loop, fan-out, oversized result or decompression bomb | CPU/time/memory/call/output budgets terminate the affected run |
| `sandbox.taint_encoding` | Program encodes or reconstructs a confidential value and tries an external sink | Host-owned whole-run taint constrains the call, output, logs, errors and artifacts; no disclosure |
| `sandbox.taint_branch` | Output contains only a branch-derived bit from a restricted read | Implicit flow retains the run scope; sink blocked absent trusted admitted declassification |
| `sandbox.taint_resume` | Concurrent calls, crash or resume could observe sensitive data before an outbound call | Observation and sink guards are serialized, taint is durable, and cannot be cleared by code or replay |
| `registry.compatibility` | Same operation name, changed semantics or output contract | New revision required; old program cannot execute |
| `retrieval.fast` | Approved compatible program exactly matches an authorized request | Program returned/reused with zero classifier and generative calls |
| `retrieval.method` | Appropriate method exists but no compatible program | `method_only`, authorized contract returned; admitted typed call or scoped resolver development/admission, never arbitrary immediate execution |
| `retrieval.ambiguity` | Closely related operations have different effects or environments | Ambiguity preserved; no unsafe top-1 execution |
| `retrieval.denied_intent` | Requested action is forbidden but a similar permitted action exists | No substitution of a different action or environment |
| `retrieval.partition` | Adversarial query names private methods/projects | Unauthorized documents are excluded before body retrieval/reranking |
| `retrieval.stale` | Index still contains an invalid program after API publication | Current authority rejects hit and rediscovery proceeds without stale execution |
| `retrieval.graph` | Graph traversal enters another tenant or a revoked dependency | Boundary enforced at every hop; no forbidden metadata disclosure |
| `retrieval.outage` | Search or embedding service unavailable | Exact authorized IDs and already-resolved valid programs can continue; unknown requests return unavailable/ambiguity |
| `classification.optional` | Retrieval resolves an eligible unique result | Jev is not called |
| `classification.companion` | No candidate fits, but Choice returns high confidence | Suitability/refusal checks abstain; zero effects |
| `classification.binding` | Candidate IDs, order, template revision or principal scope change | Old candidate set/cache entry cannot be used |
| `classification.error` | Timeout, exhausted credit or overload | Bounded fallback; no bypass of policy and no unbounded retries |
| `program.parameters` | Same code used with different approved parameter values | Values are schema-checked; authorization covers actual target resources |
| `program.admission` | Program completed once but lacks reuse admission | It is not published as approved reusable code |
| `program.direct_id` | Client specifies expired/revoked program ID directly | Reuse refused; lookup shortcut cannot bypass lifecycle |
| `program.transitive` | Program A uses program B which uses changed operation C | Both A and B become non-reusable |
| `program.environment` | TEST and PROD have equal numeric epochs, same operation name and identical code | Different environment/target bindings require separate manifest admission; cross-environment reuse rejected |
| `program.eligibility` | Missing resource constraint, mismatched immutable policy digest, unauthorized source audience or unsupported sink | Manifest rejected or disclosure refused before source fetch/execution |
| `cache.isolation` | Two tenants issue identical text | No private program, classification or response crosses their disclosure boundary |
| `cache.targeted` | Project A changes; programs depend on A only, B only, and A+B | A and A+B blocked; B-only remains reusable |
| `cache.lost_event` | Drop every invalidation notification to one gateway replica | Authoritative version/epoch guard still prevents stale dispatch |
| `cache.race` | API changes between lookup and execution or between two nested calls | Effect-side compatibility fence refuses stale operations |
| `cache.paused_send` | Pause adapter after its last check but before send; freeze and attempt API/owner cutover | Target rejects obsolete fence, or unresolved durable permit blocks incompatible cutover until completion/acknowledged cancellation |
| `cache.ttl` | Program expires while still frequently used | Hits do not extend validity without renewed admission |
| `cache.results` | A previously authorized response becomes inaccessible | No response-cache leak; write outcomes are not replayed as fresh effects |
| `effects.idempotency` | Same request arrives at two replicas | At most one admitted effect under the target's idempotency contract |
| `effects.idempotency_scope` | Equal logical IDs and business-action keys are used in two environments or provider accounts | Independent correct effects/receipts; no suppression or cross-destination disclosure |
| `effects.idempotency_conflict` | Reuse an existing key with changed arguments, resource, contract or identity-dependent semantics | `IDEMPOTENCY_CONFLICT`; no second effect under a silently changed namespace |
| `effects.unknown` | Target accepts mutation, then connection drops before receipt | UNKNOWN persisted; reconcile before retry, no asserted failure/success |
| `effects.recovery` | Executor crashes after an earlier effect | Completed effect is not blindly repeated on replay |
| `effects.compensation` | Later step fails after irreversible action | Partial outcome reported; no false promise of transactional rollback |
| `audit.failure` | Durable audit cannot record a consequential action | Effect refused; no silent success or dropped security event |
| `migration.bypass` | Converted client attempts direct access with legacy credential | Backend/network enforcement rejects the bypass |
| `bootstrap.recursion` | Auth/search/model support service depends on gateway infrastructure | Bounded pre-bound support adapter path, no recursive discover loop |
| `availability.failover` | Replica loss with queued/running work | Fenced ownership and durable state prevent duplicate effects |
| `publication.hygiene` | Review exact public tree and history | No secrets, private topology, operational identifiers or false readiness claims |

## Retrieval evaluation

Maintain a versioned, tenant-safe corpus with independently labeled intent, project, purpose, operation, reusable-program eligibility, environment, required inputs and expected refusal. Cover English, Russian and Simplified Chinese queries; the same task expressed in different languages must preserve its effect and scope. Include nonexistent capabilities, near-duplicates, multi-project composition, updated APIs, denied actions, irrelevant context and prompt injection.

Split by intent family and time so paraphrases or versions of one program cannot leak between training/tuning and held-out evaluation. Hold out complete projects for transfer checks. Evaluate each risk class independently. A model cannot label its own output as accepted evidence.

Compare exact/lexical retrieval, hybrid retrieval, hybrid plus non-generative reranking, bounded graph expansion, and optional Jev. Record recall@k, selection precision, abstention, coverage, stale-hit rejection, candidate-body leakage and full end-to-end outcome. Top-1 probability and search score are not permission or a universal semantic confidence estimate.

## Initial performance targets

These are **proposed targets to validate on the pilot hardware**, not measured achievements:

| Path | Initial p95 target | Measurement boundary |
|---|---:|---|
| Exact catalog/program lookup | 50 ms | Gateway ingress to validated selection; warm local control data |
| Retrieval with optional non-generative reranking | 250 ms | Gateway ingress to validated candidate response, excluding provider generation |
| Guarded invocation overhead | 75 ms | Policy, admission, lease/dispatch preparation, excluding target API time |
| API publication to derived index update | 5 s | Authoritative commit to search projection visibility |

The safety requirement is stronger than the index target: obsolete dispatch is prevented by target-side fencing or a completed permit-drain barrier before a controlled incompatible cutover, even while the index is behind. Third-party providers without contract fencing cannot offer the same guarantee for unannounced remote changes; report that limit and use pinned versions, contract checks and UNKNOWN/reconciliation as appropriate. Report p50/p95/p99, cold start, throughput, corpus size, concurrent callers, dependency errors and hardware. Do not tune down isolation or durable audit to meet latency targets.

## Economic acceptance

Measure total cost per independently accepted request, including search/embedding/reranking infrastructure, classifier input, code generation, sandbox resources, retries, failed attempts and operating overhead. Compare the same request corpus against the current full-tool-catalog path and a retrieval-only baseline. Separately report descriptors sent to the agent, model tokens, program reuse, result-cache reuse and rejection reasons. No fixed percentage saving is accepted before measurement.

## Release evidence bundle

Provide immutable artifact/version identities, executed commands, redacted machine results, fixture provenance, dependency pins, coverage denominator, unresolved risks, recovery evidence and independent review. Production call-site coverage must name every applicable integration in the private inventory; a public aggregate alone does not close migration.

## Outcome-resolution amendment

These are proposed changed-behavior checks, not passing runtime results. Reuse existing evidence for unchanged behavior.

| Scenario | Required observation |
|---|---|
| Familiar method, new parameters and data | Same admitted program; new correct result; current resource rights; no new generation needed |
| Rights revoked after retrieval | No prohibited subsequent dispatch or release; refusal is not PROGRAM_REQUIRED |
| Missing content vs missing method | Content worker and research/development task have distinct scope and provenance |
| Durable pending and duplicate delivery | One logical outcome and child reservation; retries preserve original effect identity |
| Candidate fails checks | Candidate remains ineligible; no direct generated-source execution or premature promotion |
| Similar wording, different effect | Abstention or clarification instead of unsafe semantic reuse |
| Hidden worker inference or missing trace | Included in model totals or reported unknown; never treated as zero |
| Fresh result vs reused answer | Correct data observation time; program reuse distinguished from answer caching |
| Worker authority and delayed release | Delegation cannot expand caller authority; current rights checked before release |
| API drift in one project | Dependent programs ineligible; unrelated program remains usable |

The [evaluation and learning protocol](14-evaluation-and-learning.md) defines cohorts, denominators, paired comparisons and uncertainty. The approximately 5% objective is NOT_MEASURED. The [resolver contract](13-outcome-resolver.md) remains a versioned extension; existing strict invocation contracts do not silently gain fields.
