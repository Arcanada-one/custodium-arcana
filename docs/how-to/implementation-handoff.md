# Prepare the first implementation

## First implementation target — universal mailbox

Use [the v1.1 mailbox pilot](../reference/11-universal-mailbox-pilot.md), [client qualification](../reference/12-client-compatibility.md) and [pilot DAG](../../specifications/mailbox-pilot-delivery-graph.json). Preserve current producer authorities and existing engineering lanes. A global mailbox surface cannot receive new cross-boundary users before namespace/isolation evidence. Real send/reply and recovery are part of pilot acceptance; documentation, public source or a read-only mock cannot establish deployment. The original handoff below remains the baseline outside that explicit sequence amendment.


This handoff starts an implementation from the specification package. It does not claim that a server or deployment already exists.

1. Read the [technical specification](../reference/01-technical-specification.md), [security model](../reference/03-security-and-access.md), [cache contract](../reference/04-cache-and-invalidation.md) and [Scrutator changes](../reference/10-scrutator-integration.md).
2. Reconcile the deployment owner's existing Custodium work with the [delivery graph](../reference/07-delivery-plan.md). Reuse native work items and authority records; do not create a parallel task tracker from this file.
3. Verify identity, repository permissions, implementation environment and current producer contracts. Do not copy private operational files or history into this project.
4. Approve the precise operation, program, candidate-set and invalidation contracts. The [JSON schemas](../../specifications/README.md) are proposals, not already supported producer DTOs.
5. Select the first two read-only operations and define synthetic fixtures, grants, resource boundaries, errors and verification. Capture the producers' actual behavior through their authorized test routes before writing adapters.
6. Select a hardened execution boundary and demonstrate isolation. Do not substitute an in-process JavaScript context or an unhardened runtime for this evidence.
7. Implement current authorization, durable dispatch, credential leases and registry epoch checks before adding retrieval automation or write effects.
8. Index only sanitized operation/program metadata through the new Scrutator projection contract. Prove prefiltering, stale-hit rejection and the fast reusable-program path with zero Jev and generative calls.
9. Expose the two MCP tools and the typed invocation API. Prove parity and nested-call authorization. Caller-generated code is admitted and executed; no redundant server-side generation is required.
10. Run the [acceptance scenarios](../reference/08-acceptance.md), obtain independent review and publish only the verified scope. Introduce writes, optional Jev and external ingress through their separate gates.

## First demonstrable outcome

A tenant-authorized caller retrieves a suitable program for a bounded read, supplies parameters and receives the expected output and receipt. A second request reuses it. Changing its API invalidates it immediately at admission/dispatch while another project's program still works. A revoked caller cannot reuse, resume or read its former output. No provider credential leaves the trusted adapter.

## Required handoff evidence

Report the exact source and artifact versions, executed checks and outcomes, producer contract pins, scope coverage, private-route verification, effect readback, secret canary results and remaining unmeasured requirements. Report deployment and public project-card publication separately from repository creation and documentation delivery.

## Decisions still requiring implementation evidence

The precise isolation technology, storage engine, cryptographic root, Auth producer mapping, deployment topology, latency budgets, signed artifact mechanism and retention obligations must be resolved for the admitted environment. A prototype may use conforming test doubles, but cannot claim live integration or production security from them.
