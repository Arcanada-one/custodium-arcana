# Custodium Arcana

## Current delivery sequence — version 1.1

The first pilot is universal permissioned mailbox MCP, including scoped reads, actual send/reply, delivery reconciliation and explicit processing acknowledgment. Read [the v1.1 pilot](docs/reference/11-universal-mailbox-pilot.md), [client qualification](docs/reference/12-client-compatibility.md) and [the pilot DAG](specifications/mailbox-pilot-delivery-graph.json). These amend the original read-only-first sequencing; broad external access remains later. All baseline security, retrieval, cache and authority rules remain binding. Runtime and interoperability are NOT_MEASURED.


**Find the right capability. Reuse verified code. Execute without exposing credentials.**

Custodium Arcana is an open-source design for a self-hosted capability gateway and secret broker. It connects agents and services to authorized operations through a private network. Its Code Mode interface keeps tool descriptions small while allowing programs to compose several operations under one consistent execution policy.

## Project status

This repository contains the implementation specification, proposed contracts, integration plan and acceptance criteria, and a first runnable portable gateway (`custodium/`, version 0.3.0). The gateway serves exactly three MCP tools — `custodium.search`, `custodium.describe` and `custodium.execute` (profile `custodium.mcp/2`) — over a SQLite catalog of registered project contracts and parameterized programs. It runs without any Arcanada service and without a language model: see [Run the portable gateway](docs/how-to/run-the-gateway.md).

Version 0.3.0 is a development release. Its search is exact and lexical; vector, graph and Scrutator adapters, OAuth client admission and an OS-level sandbox are not implemented yet. No production deployment, security certification, performance improvement or autonomy level is implied.

The design extends the Custodium product concept. It integrates with identity, capability, search and execution authorities instead of replacing them. Implementations can provide equivalent conforming adapters outside the Arcanada ecosystem.

## The normal request path

1. Authenticate the caller and restrict discovery to its allowed scope.
2. Search approved program metadata and operation contracts through Scrutator: exact identifiers, structured filters, lexical search, embeddings, bounded graph expansion and reranking.
3. Reuse a suitable approved program when its contract, dependencies and current permissions remain valid.
4. If only an operation is found, return its precise contract. The calling agent can write the missing code and submit it for constrained execution.
5. Use an optional Jev classifier through Model Connector only when retrieval remains ambiguous and the applicable data policy permits it.
6. Check authorization before every nested operation and before returning its result. Only a trusted adapter resolves a short-lived credential lease.

Embeddings and neural rerankers are distinct from generative model calls. A normal successful retrieval and program-reuse path requires neither text generation nor an external classifier.

## Documentation

### Reference

- [Technical specification](docs/reference/01-technical-specification.md)
- [Architecture and execution contracts](docs/reference/02-architecture.md)
- [Security and access model](docs/reference/03-security-and-access.md)
- [Caching and targeted invalidation](docs/reference/04-cache-and-invalidation.md)
- [Retrieval and optional classification](docs/reference/05-classification.md)
- [Ecosystem integration coverage](docs/reference/06-integration-inventory.md)
- [Dependency and delivery plan](docs/reference/07-delivery-plan.md)
- [Acceptance criteria](docs/reference/08-acceptance.md)
- [Sources and evidence limits](docs/reference/09-sources.md)
- [Scrutator integration changes](docs/reference/10-scrutator-integration.md)
- [Machine-readable contracts](specifications/README.md)

### Explanation

- [Design decisions](docs/explanation/design-decisions.md)

### How-to

- [Run the portable gateway](docs/how-to/run-the-gateway.md)
- [Prepare the first implementation](docs/how-to/implementation-handoff.md)
- [Publish the project card](docs/how-to/project-card.md)

### Tutorial

- [Walk through a synthetic request](docs/tutorials/request-walkthrough.md)

## Boundaries

Auth supplies identity and authorization relationships. A capability registry owns operation contracts. Scrutator provides derived search projections. Custodium owns the guarded invocation path, reusable-program lifecycle, credential brokerage and execution receipts. Target services remain authoritative for their data and effects.

Generated code receives capability proxies, never provider credentials or arbitrary network access. Internal service calls use private routes. Optional external MCP access has a separate ingress policy. External model and SaaS providers are reached only by approved server-side egress adapters.

## Contributing

Read [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). All examples are synthetic. The repository must remain free of credentials, deployment inventories, private hostnames, personal data and private operational history.

License: [MIT](LICENSE).
