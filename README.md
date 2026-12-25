# Custodium Arcana

## Current delivery sequence — version 1.1

The first pilot is universal permissioned mailbox MCP, including scoped reads, actual send/reply, delivery reconciliation and explicit processing acknowledgment. Read [the v1.1 pilot](docs/reference/11-universal-mailbox-pilot.md), [client qualification](docs/reference/12-client-compatibility.md) and [the pilot DAG](specifications/mailbox-pilot-delivery-graph.json). These amend the original read-only-first sequencing; broad external access remains later. All baseline security, retrieval, cache and authority rules remain binding. Personal-client admission and interoperability across services remain NOT_MEASURED; the portable development gateway is described below.


**Find the right capability. Reuse verified code. Execute without exposing credentials.**

Custodium Arcana is an open-source capability-gateway project and secret-broker design. It connects agents and services to authorized operations through a private network. Its Code Mode interface keeps tool descriptions small while allowing programs to compose several operations under one consistent execution policy.

## Project status

This repository contains the implementation specification, proposed contracts, integration plan and acceptance criteria, and a first runnable portable gateway (`custodium/`, version 0.3.2). The gateway serves exactly three MCP tools — `custodium.search`, `custodium.describe` and `custodium.execute` (profile `custodium.mcp/2`) — over a SQLite catalog of registered project contracts and parameterized programs. It runs without any Arcanada service and without a language model: see [Run the portable gateway](docs/how-to/run-the-gateway.md).

Version 0.3.2 is a development release. Its search is exact and lexical; vector, graph and Scrutator adapters, OAuth client admission and an OS-level sandbox are not implemented yet. No production deployment, security certification, performance improvement or autonomy level is implied.

The design extends the Custodium product concept. It integrates with identity, capability, search and execution authorities instead of replacing them. Implementations can provide equivalent conforming adapters outside Arcanada, the Laboratory of Autonomous Systems and Technologies (LAST).

## The outcome-first request path

The target is a stable request for an outcome. The resolver decides whether a reusable method is sufficient or a scoped specialist must help. The approximately 5% LLM-use objective for familiar tasks is a hypothesis, **NOT_MEASURED**, with all downstream workers and retries included.

1. Authenticate the caller and restrict discovery to its current allowed scope.
2. Find an authorized current result, data reference, skill, operation or admitted parameterized program. Exact and lexical lookup work in the portable gateway; Scrutator hybrid retrieval and broader outcome resolution are integration targets.
3. Validate required parameters and reuse the applicable method with fresh data and current dependencies. Reusing source does not reuse an old authorization grant or last week's answer.
4. If no admitted method covers the outcome, the proposed resolver extension delegates a bounded task to an authorized worker and returns a durable pending reference through the same logical request interface. Missing knowledge creates a linked research/development task.
5. A worker may use a model when necessary and permitted. New source remains a candidate until focused checks and admission establish its supported scope; the caller never executes unreviewed generated code.
6. Check authorization before every nested operation and before returning data. Only a trusted adapter resolves credentials. Denial, missing method, ambiguity, stale state and unavailable dependency have different next actions.

The public MCP surface remains exactly **search, describe, execute**. A general outcome/worker contract is proposed, not silently added to the strict current invocation schema. Read [outcome resolution](docs/reference/13-outcome-resolver.md), [evaluation and learning](docs/reference/14-evaluation-and-learning.md) and [the current roadmap](docs/reference/15-current-roadmap.md).

Embeddings and non-generative rerankers have their own compute costs. A successful exact retrieval and approved-program path needs no generative model or external classifier. A model used by an outer ChatGPT agent still counts in a whole-agent measurement.

## Documentation

### Reference

- [Technical specification](docs/reference/01-technical-specification.md)
- [Architecture and execution contracts](docs/reference/02-architecture.md)
- [Security and access model](docs/reference/03-security-and-access.md)
- [Caching and targeted invalidation](docs/reference/04-cache-and-invalidation.md)
- [Retrieval and optional classification](docs/reference/05-classification.md)
- [Laboratory integration coverage](docs/reference/06-integration-inventory.md)
- [Dependency and delivery plan](docs/reference/07-delivery-plan.md)
- [Acceptance criteria](docs/reference/08-acceptance.md)
- [Sources and evidence limits](docs/reference/09-sources.md)
- [Scrutator integration changes](docs/reference/10-scrutator-integration.md)
- [Outcome resolver and conditional workers](docs/reference/13-outcome-resolver.md)
- [Evaluation and learning protocol](docs/reference/14-evaluation-and-learning.md)
- [Current program-library and integration roadmap](docs/reference/15-current-roadmap.md)
- [Invocation observations: local capture, reading and transaction failures](docs/reference/16-invocation-observations.md)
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

Auth supplies identity and authorization relationships. Talomnia supplies roles, skills and blueprints; Knowledge Contract supplies hypotheses and success criteria. A capability registry owns operation contracts. Scrutator provides derived search projections. Model Connector owns admitted model access. Custodium owns the guarded invocation path, reusable-program lifecycle, credential brokerage and execution receipts. Target services remain authoritative for their data and effects.

Generated code receives capability proxies, never provider credentials or arbitrary network access. Internal service calls use private routes. Optional external MCP access has a separate ingress policy. External model and SaaS providers are reached only by approved server-side egress adapters.

## Contributing

Read [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). All examples are synthetic. The repository must remain free of credentials, deployment inventories, private hostnames, personal data and private operational history.

## About

Custodium Arcana is a project of the Arcanada Laboratory: <https://arcanada.ai/en/>. Contact: mail@arcanada.ai.

Project page: <https://arcanada.ai/en/ecosystem/custodium-arcana>.

License: [MIT](LICENSE).
