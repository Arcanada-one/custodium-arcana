# Retrieval-first routing and optional Jev classification

**Status:** proposed implementation contract, 2026-12-01. The current Model Connector integration is distinguished below from new work required for method and program routing.

Related documents: [technical specification](01-technical-specification.md), [architecture](02-architecture.md), [security](03-security-and-access.md), [caches](04-cache-and-invalidation.md), [integration inventory](06-integration-inventory.md), [delivery plan](07-delivery-plan.md), [acceptance](08-acceptance.md), [sources](09-sources.md), and [Scrutator integration](10-scrutator-integration.md).

## 1. The normal path uses retrieval

Custodium first searches the existing Scrutator infrastructure for **both operations and approved reusable programs**. Lexical, vector, graph, and hybrid retrieval are eligible implementations. Embeddings and neural rerankers are not necessarily generative language models; their compute and latency still count toward the total cost.

If the request has one suitable, current, authorized program with valid typed arguments, Custodium reuses it without a Jev request or a code-generation request. If a suitable operation exists but no reusable program does, Custodium returns its authorized exact contract. An admitted typed direct call may already suffice. Otherwise the proposed outcome resolver delegates scoped development and admission; the caller does not generate and immediately run arbitrary source. Worker use of a model is conditional, not mandatory.

Jev is an **optional ambiguity fallback**, not a mandatory stage. Its purpose is to help distinguish plausible authorized candidates when retrieval alone cannot establish a suitable route. Disabling Jev, exhausting its budget, or losing the provider must leave deterministic discovery and execution available.

An explicit operation/program ID avoids semantic selection. The server still checks existence, current versions, visibility, resource scope, and execution permissions.

## 2. A hierarchy without forced early decisions

Discovery supports two entry directions: project first, or purpose first. Both converge on a catalog identity:

```text
project / service / capability-purpose / operation
project / capability-purpose / approved-program
```

These are catalog dimensions rather than a requirement for four network calls. Scrutator can retrieve across them in one query. Filters supplied by the caller constrain the search; they are not silently rewritten by a classifier.

Before retrieval, authentication establishes principal, tenant, audience, and environment. The server applies disclosure policy to candidate metadata. The returned candidate set must not reveal prohibited methods through descriptions, counts, snippets, or debugging details. An authorized view is a filter over the real catalog, not a new source of permissions.

Each candidate includes stable ID, kind, purpose, approved descriptive text, input/output contract references, effect class, environment constraints, source revision, dependency digest, and verification status. Method or program names alone are insufficient for semantic matching.

The hierarchy supports several candidate branches. A close project-level decision must not permanently discard the correct lower-level method. Multi-project requests can produce multiple candidates for the caller's planner; they need not be forced into one operation.

## 3. Retrieval outcomes and the unique-match gate

The search result has one of three semantic states:

| Outcome | Meaning | Next step |
|---|---|---|
| `unique` | One candidate passes intent, scope, contract, and freshness checks; no unresolved competing candidate remains | Return the eligible program or exact operation contract |
| `ambiguous` | Several plausible candidates remain, or evidence is insufficient to distinguish them | Return bounded candidates; optionally ask Jev under policy |
| `no_match` | No current, permitted candidate satisfies the requested intent | Report the gap or return schema-discovery guidance; do not invent an operation |

ANN top-1, a high cosine score, or a large score margin alone cannot establish unique. The gate also checks requested purpose, resource, account scope, input compatibility, expected output, effects, and environment. The result records the retrieval evidence and revisions used to reach that status.

Scrutator indexes are asynchronous derived data. Every candidate must be resolved against the current manifest and dependency state before it can become eligible. A stale hit is rejected or refreshed; its old description cannot authorize execution.

A program match is usable only if the caller can bind valid arguments without inventing missing data. Missing required arguments are reported explicitly. A new retrieval or classification pass cannot substitute guessed values for absent resource IDs.

If a requested operation is denied, selection must not execute a similar allowed operation with different meaning. In particular, a PROD request cannot become a TEST request, deletion cannot become archival, and a request for one tenant cannot be redirected to another. The service can explain or return the allowed catalog view without disclosing restricted metadata.

## 4. End-to-end selection procedure

1. Establish identity and preserve the caller's explicit project, environment, resource, and effect constraints.
2. Resolve an explicit ID directly, when present.
3. Query Scrutator for methods and reusable programs under the authorized disclosure scope.
4. Resolve returned IDs against the current catalog and program registry; remove stale, expired, revoked, or unauthorized candidates.
5. Evaluate intent and typed-contract compatibility. Prefer a suitable approved program when it implements the requested behavior.
6. For unique program matches, bind validated arguments and use the normal execution gate with no classifier/generator call.
7. For unique method matches without a program, disclose the authorized schema. Use an already admitted typed operation if sufficient; otherwise follow resolver-owned scoped development and admission.
8. For ambiguity, return evidence and optionally use the registered Model Connector classification route.
9. Validate the classifier response against the original candidate set. It can narrow recommendations, not create a capability.
10. Before every resulting capability dispatch, repeat the current checks described in the security and cache specifications.

The server may cache selection evidence, but a cache hit cannot skip steps involving current authority. Reuse of source, reuse of results, and effect deduplication remain separate mechanisms.

## 5. The verified model is Jev from TypeSafe AI

The name is **Jev**, from **TypeSafe AI**. It produces typed decisions and probability distributions rather than generating code. The official documentation available on 2026-12-01 lists `jev-1.14.0` as the current stable model. Production rollout must verify the account's available models through the provider integration and pin a tested version; `jev-latest` is a moving alias.

The upstream Choice primitive accepts up to 255 options and returns `choice`, `probabilities`, and `confidence`. Default documented context limits are 64k per request and 32k for state plus one question. These vendor limits **do not override the narrower Model Connector contract**.

Sources: [TypeSafe introduction](https://docs.typesafe.ai/introduction), [models](https://docs.typesafe.ai/models), [Choice](https://docs.typesafe.ai/primitives/choice), and [available models API](https://docs.typesafe.ai/api/list-models).

## 6. Use the existing Model Connector boundary

Custodium must call Model Connector over the private mesh. It must not add a parallel direct TypeSafe integration, store a separate TypeSafe key, or expose provider credentials to an agent. Model Connector's provider adapter owns the authorized external inference request.

The currently documented integration uses `POST /v1/decisions` and registered templates. Its constraints include:

- `template` or `template_ref` identifies a registered template; optional schema/version identifiers are `DecisionRequest` and `v1`.
- Inline `questions`, `instructions`, and `criteria` are refused before the provider call.
- Choice sets are limited to **2–32**, narrower than upstream's 255.
- State is limited to **18,000 characters**, and individual templates impose their own validation.
- The integration is **shadow only**, with `action=none`; results are advisory and cannot currently drive enforced routing.
- Current templates include bounded task-domain and retrieval-relevance examples. They are not a ready-made arbitrary API-method router, and their parameter schemas do not accept a new dynamic candidate set.

Evidence: [current decisions reference](https://github.com/Arcanada-one/model-connector/blob/d2d2e80430e121286fd3d7f6a517f29b63645bb1/documentation/reference/jev-decisions.md), [request DTO](https://github.com/Arcanada-one/model-connector/blob/d2d2e80430e121286fd3d7f6a517f29b63645bb1/src/decisions/dto/decision-request.dto.ts), and [template registry](https://github.com/Arcanada-one/model-connector/blob/d2d2e80430e121286fd3d7f6a517f29b63645bb1/src/decisions/templates/registry.ts).

These are implementation facts for the cited snapshot, not a claim that the new router has shipped. The rollout must reread the live contract and resolve any changes through versioned compatibility work.

### Required extension gate

Method/program routing requires new registered, versioned templates and a typed binding to an authorized candidate snapshot. This is explicit new work, not permission to relax the existing inline-prompt prohibition.

The proposed binding carries an opaque candidate-set reference, digest, tenant/audience/environment scope, catalog revisions, and expiration. A trusted resolver supplies approved descriptive fields. Model Connector validates the snapshot and expands only its registered template logic. It does not accept caller-written prompt instructions or arbitrary criteria.

Each classification question stays within 2–32 choices. Larger ambiguous sets are reduced by retrieval, hierarchy, or bounded candidate groups. The allowed candidate set cannot grow after classification; a changed snapshot requires reevaluation. If the current DTO cannot express the binding, the extension must land before use. Existing endpoints continue rejecting unsupported fields.

Template registration, privacy review, provider-version verification, and candidate-binding tests are prerequisites. Promotion proceeds **shadow → offline/held-out evaluation → limited routing experiment → enforced advisory selection**. Even after promotion, execution authorization remains deterministic and separate.

## 7. Abstention is mandatory when Jev is used

Choice always picks an option, even if none fits; an unsuitable option can receive high probability. TypeSafe recommends a companion Noul asking whether any candidate actually fits the input. The service must support abstention rather than treating top-1 as a command.

The classifier adapter checks:

- A valid response for the pinned model and registered template.
- Returned IDs belong to the exact authorized candidate snapshot.
- The companion fit question passes an empirically selected threshold.
- The selected candidate's probability and separation from competitors meet the evaluated routing policy.
- The candidate still preserves the original intent, resource, and environment.

Low confidence, out-of-domain input, unsupported composition, missing arguments, or inconsistent answers produce abstention. Deterministic retrieval, an admitted scoped worker over a small authorized schema set, or a targeted clarification remain available.

`confidence` describes the probability distribution's concentration. For a fixed-size Choice set it is a transformation of the highest probability, so checking both does not provide independent confirmation. A second-best probability supplies additional information about a close competitor. Thresholds must be calibrated on Arcanada's own held-out data, separately by risk and language; vendor claims do not establish application accuracy.

Sources: [companion Noul](https://docs.typesafe.ai/patterns/companion-noul), [confidence](https://docs.typesafe.ai/confidence), and [hierarchical classification](https://docs.typesafe.ai/cookbooks/hierarchical_classification).

## 8. Upstream request example: reference fixture only

The following illustrates the documented **TypeSafe upstream shape** for adapter tests. It is **not** a valid current `/v1/decisions` body and must not be sent directly by Custodium. A registered Model Connector template would construct the provider request internally after the extension gate.

```json
{
  "model": "jev-1.14.0",
  "state": {
    "request": "List the open tasks in the requested project.",
    "candidates": {
      "tasks_list": "Read a filtered list of tasks.",
      "notes_read": "Read one note identified by its note ID."
    }
  },
  "questions": {
    "candidate": {
      "type": "choice",
      "instructions": "Which listed candidate matches the requested operation?",
      "criteria": {
        "tasks_list": "List tasks, optionally filtering their state.",
        "notes_read": "Read the contents of one identified note."
      }
    },
    "any_candidate_fits": {
      "type": "noul",
      "instructions": "Does at least one listed candidate perform the requested kind of operation?",
      "criteria": {
        "true": "A listed operation matches the requested kind of work.",
        "false": "None matches, or the request requires an unlisted operation."
      }
    }
  }
}
```

Provider authentication is supplied by Model Connector's credential boundary, never embedded in this fixture. Jev does not receive authority to execute either candidate. The API shape is documented in [System One API](https://docs.typesafe.ai/api/system-one).

## 9. Privacy and external inference

Retrieval within the approved infrastructure is the default. Before optional external classification, policy must approve both request content and candidate metadata for transmission. Catalog visibility to the caller does not automatically authorize disclosure to a third-party model.

Send a minimal task description and approved method/program metadata. Remove secrets, tokens, deployment addresses, unnecessary personal information, and complete API results. Requests that cannot be safely reduced without changing meaning remain on the local retrieval/caller path. Redaction must not turn a confidential operation into a misleading apparently benign one.

The provider states that customer inputs/outputs are not used for model training, standard retention has no published fixed duration, and processing currently occurs in the United States. ZDR is available by request and must be confirmed for the actual organization; documentation does not prove this account has enabled it.

Sensitive-data use requires the deployment's approved privacy settings and data-transfer policy. Unsupported data classes do not fall through to another external provider automatically. Model Connector, rather than Custodium, controls provider egress and credential use.

Sources: [data handling](https://help.typesafe.ai/articles/5974925716) and [ZDR setup](https://help.typesafe.ai/articles/9520184411).

## 10. Classification cache and provenance

The cache key includes tenant, audience, environment, disclosure scope, canonical intent/context, authorized candidate-set digest, catalog/program dependency revisions, retrieval/index/embedding/reranker revisions, exact provider model, template version, and routing-policy revision.

Cache entries store advice and evidence, not an allow decision. Every reuse verifies current candidate eligibility and permissions. Updating a project invalidates only affected dependencies. Changing the candidate set, template, or model changes the cache identity. Expired or invalidated program IDs cannot reappear as executable recommendations through a cached classification.

Store selected IDs, probability summaries, abstention reason, version digests, latency, and usage without raw sensitive payloads. Logging a digest does not automatically make its source nonpersonal. Full state retention needs an explicit data policy.

## 11. Evaluation and cost

Build a versioned corpus covering **Russian, English, and Simplified Chinese**. Include clear requests, synonymous phrasing, close operations, multi-project composition, unseen projects, no matching method, denied operations, wrong environment, stale programs, missing inputs, adversarial content, and deliberately reordered candidates.

Use separate development, calibration, and held-out splits. Avoid leaking paraphrases of one case across splits. Report per-language and per-project results, not only an aggregate.

Compare at least:

1. Existing agent tool selection.
2. Scrutator retrieval with current-manifest checks.
3. The same path with optional Jev only on ambiguity.
4. Approved program reuse with no new generation.

Primary metrics are independently verified task success, total cost per verified success, and p50/p95 latency. Also report retrieval top-k recall, unique-route precision, ambiguity/abstention rates, false-unique errors, reusable-program coverage, external-model call rate, and attempted intent/environment substitutions. Unauthorized execution must remain zero regardless of classifier accuracy.

The official price observed on **2026-12-01** is **$0.042 per million input tokens**, with output tokens free. Illustrative arithmetic only: 100,000 classification calls at 2,000 input tokens each total 200 million tokens, or **$8.40** for that inference. This excludes retrieval, generation, retries, infrastructure, and validation. The common program-reuse path makes zero Jev/generation calls but still incurs execution and retrieval costs.

Source: [TypeSafe pricing](https://help.typesafe.ai/articles/5187202169-how-much-does-jev-cost). Production accounting uses measured provider usage and dated prices; no fixed savings percentage is promised.

## 12. Failure handling and rollout acceptance

402, 429, overload, timeout, malformed output, unavailable model, and denied data transmission return to the bounded local/caller path or an explicit unresolved result. Retries have deadlines and budgets. They cannot bypass authentication, template registration, or privacy controls.

Acceptance evidence must show:

- A unique current program executes without Jev or a generative model.
- A unique method without a program returns authorized exact schemas; an admitted typed call or resolver-linked development/admission follows.
- Stale Scrutator hits are rejected against current registry state.
- Ambiguity does not execute a guessed route.
- The optional classifier uses only registered Model Connector templates over private transport.
- Current shadow decisions have no execution effect.
- The new candidate binding rejects altered scope, unknown candidates, and inline prompts.
- Classification cannot grant rights, choose secrets, change environments, or remove approvals.
- Provider failure and disabled Jev preserve the normal retrieval path.
- Program reuse and effect deduplication remain independent.

TypeSafe itself documents sensitivity to literal wording, irrelevant context, adversarial content, option order, numeric tasks, and generation requests. These become explicit evaluation categories rather than assumptions of perfect routing. See [model limitations](https://docs.typesafe.ai/model-jaggedness).

## Outcome and learning amendment

The resolver, not the caller, owns conditional specialist selection under [the outcome contract](13-outcome-resolver.md). Optional Jev candidate ranking is distinct from content generation and missing-method research. All model use, including workers and retries, is counted within [the declared evaluation boundary](14-evaluation-and-learning.md). Approximately 5% LLM use is NOT_MEASURED; a classifier-cost illustration is not an end-to-end savings result.
