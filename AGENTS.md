# Instructions for contributors and agents

## Start here

Read the README, technical specification, security model, cache contract and the implementation handoff before making a change. This is a specification-first repository; do not describe a documented target as a deployed capability.

## Authority and architecture

- Preserve the separation of identity, authorization, retrieval, program selection, credential brokerage and execution.
- Use the existing identity provider. Do not introduce another user, token or permission authority for an ecosystem deployment.
- Route all agent tool calls and application-level inter-service API calls through the admitted capability execution path. Pre-approved infrastructure support calls use the same controlled adapter plane without recursively entering discovery.
- Default to private network routes. External ingress and provider egress require explicit, separate policies.
- Prefer exact resolution and Scrutator retrieval of approved programs and operation contracts. Do not add a generative or paid classification call to a request that can be resolved safely by retrieval.
- Use Jev only through an admitted Model Connector integration. A classifier, embedding score or graph edge never grants permission.
- Revalidate every nested operation and every reused program against current contracts and authorization. Runtime checks must remain safe when invalidation events are delayed or lost.
- Generated programs cannot obtain credentials, arbitrary sockets, host files, processes or cloud metadata. Trusted adapters use bounded leases.
- Preserve UNKNOWN effect outcomes. A retry must never repeat an uncertain non-idempotent effect without reconciliation.

## Outcome resolution and reusable methods

- Preserve exactly three public MCP tools: search, describe and execute. New outcome semantics require an explicitly versioned registered operation or internal port; do not silently extend strict CapabilityRequest v1 or add a fourth tool.
- The caller requests an outcome. The resolver decides whether authorized current data or an admitted parameterized method is sufficient, or a scoped specialist task is required. A worker's credentials never enlarge the caller's authority.
- Keep missing data, missing method, denial, ambiguity, stale state, unavailability and unknown effects distinct. Refusal must not invite code generation or repeated prohibited calls.
- Generated source is a candidate until its supported scope passes focused checks and admission. Reuse methods with new typed parameters; do not create per-date, per-folder or per-agent copies.
- Account for every model call and delegated child inside the declared measurement boundary, including retries, interpretation and summaries. Approximately 5% LLM use is a hypothesis, not an achieved rate. Missing telemetry is NOT_MEASURED.
- Maintain producer descriptors, evidence-linked skill/program metadata, dependency invalidation and archive rules. Use [outcome resolution](docs/reference/13-outcome-resolver.md), [evaluation](docs/reference/14-evaluation-and-learning.md) and [the current roadmap](docs/reference/15-current-roadmap.md).

## Change discipline

- For work managed by Arcanada, follow the owner's canonical main-only delivery policy supplied through the authorized project bootstrap. Coordinate changes in the existing main checkout with one integrator, run the minimum checks relevant to the change, and publish only by fast-forward to main. Do not create feature branches or new PR/MRs. Preserve other contributors' work, authorized access, public-content hygiene and concrete changed security or data-risk checks. Never approve your own protected change.
- For Arcanada-managed implementation, use the one canonical physical source directory on main, shared by all agents. Name it and assigned paths in implementation briefs; only the integrator mutates Git state. Never create an additional clone, worktree, copied or exported implementation source, or alternate checkout/index, including temporary, detached, container or second-host variants. Coordinate contention in the existing directory.
- Follow the implementation environment and native task tracker required by the deployment owner. Documentation package identifiers are not task records.
- Include the concrete compatibility impact, verification and migration path for contract changes.
- Keep authoritative metadata and derived search projections separate. A search-index hit is not authorization or version truth.
- New cache paths require tenant/environment isolation, dependency accounting and explicit invalidation semantics.

## Public repository hygiene

All shipped instructions and documentation are English. Use synthetic examples. Do not commit secrets, credentials, private endpoints, deployment topology, private task identifiers, raw production logs, user input or cached production programs. Never copy private repository history into this repository. Validate the exact proposed public tree before publishing.

## Documentation

Use docs/tutorials, docs/how-to, docs/reference and docs/explanation. Keep machine-readable proposals in specifications. Identify examples and proposed defaults clearly. Any assertion of production readiness, performance, cost savings or autonomy requires measured evidence.
