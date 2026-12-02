# Design decisions

## Product identity

**Custodium Arcana** describes a guardian of capabilities and credentials. The implementation extends the existing product concept into a retrieval-first Code Mode gateway. Creating an unrelated second secret broker would introduce duplicate ownership, policy and revocation paths. Custodium retains a clear integration boundary with identity, capability metadata, knowledge and native task systems.

## Search before inference

The catalog contains both methods and reusable programs. Exact resolution and Scrutator retrieval are the default. A current approved program can satisfy a request without another model call. A method-only match lets the calling agent generate code once from a precise contract. Optional Jev classification addresses residual ambiguity; it is neither mandatory nor an authorization mechanism.

This decision is reversed for a particular request class only if a held-out evaluation shows that another admitted route improves total accepted-request cost and accuracy while preserving all security conditions. Search and inference are measured end to end, including failures and retries.

## One logical execution boundary

MCP, REST and typed service clients create the same internal capability invocation. A normal application already knows its method and should not pay for semantic discovery or code generation on every request. Generated programs compose calls through the same guarded dispatcher.

The service is logical, not a single machine. Multiple ingress and execution replicas use durable ownership and current epochs. Infrastructure support adapters are pre-bound and bounded so the gateway can validate identities and consult search without recursively invoking its own discovery path.

## Separate authorizations and credentials

An agent credential authenticates the caller to the gateway. A provider credential authorizes a trusted adapter to contact the target. These are different credentials and must not be passed through interchangeably. Auth is the identity and relationship authority; Custodium applies per-action obligations and brokers opaque leases. Generated code sees neither raw provider keys nor an unrestricted secret-reading method.

## Compatibility before TTL

TTL limits how long a program can be considered for reuse. Current operation, semantic, adapter, runtime and policy compatibility determine whether it may execute now. Project/operation epochs and transitive dependency indexes make API changes selective. Lost invalidation messages cannot defeat the authoritative dispatch fence.

## Open implementation, private operational data

Publish product source, interfaces, synthetic fixtures and documentation. Keep deployed routes, tenants, provider bindings, real programs, raw logs and credentials in protected operational stores. Start public history from an explicit allowlist. A public codebase does not imply public service access or disclosure of deployment topology.

## Independent constraints

Credential non-disclosure, permission enforcement, semantic suitability and effect correctness are separate properties. A safe sandbox can execute the wrong permitted action; a correct search result can become stale; an HTTP success can conceal an uncertain business outcome. The acceptance suite tests each property independently before assessing cost and latency.
