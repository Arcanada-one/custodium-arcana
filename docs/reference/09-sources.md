# Sources and evidence limits

Research baseline: **2026-12-01**. Outcome-resolution amendment: **2026-12-03**. Source implementations establish an observed baseline; they do not prove that a deployment is current or that this proposed integration works. All requirements, proposed defaults, delivery priorities and acceptance thresholds in this package are design decisions unless a statement explicitly attributes them to a source.

## Primary external sources

| Source | What it establishes |
|---|---|
| [Cloudflare Code Mode MCP guide](https://developers.cloudflare.com/agents/model-context-protocol/guides/build-codemode-mcp-server/) | Single-code and search/execute wrappers; experimental status; host-side authorization obligations |
| [Code Mode API reference](https://developers.cloudflare.com/agents/tools/codemode/api-reference/) | Runtime, executor and connector interfaces; on-demand search and description |
| [Durable Code Mode runtime](https://developers.cloudflare.com/agents/tools/codemode/durable-runtime/) | Durable execution history, pending approvals, snippets and application-level compensation |
| [How Code Mode works](https://developers.cloudflare.com/agents/tools/codemode/how-it-works/) | Separation of generated programs, host connectors and execution |
| [MCP Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | Protected HTTP resource authorization and token audience requirements |
| [MCP Security Best Practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices) | Token passthrough, confused-deputy and discovery/SSRF boundaries |
| [Cloudflare workerd](https://github.com/cloudflare/workerd) | Self-hosted runtime characteristics and need for an additional security boundary for hostile code |
| [Node.js vm](https://nodejs.org/api/vm.html) | A JavaScript context is not a security mechanism for untrusted programs |
| [TypeSafe models](https://docs.typesafe.ai/models) | Jev model versions and provider context limits |
| [TypeSafe Choice](https://docs.typesafe.ai/primitives/choice) | Typed candidate selection; provider option limit |
| [Companion Noul](https://docs.typesafe.ai/patterns/companion-noul) | An explicit suitability check when Choice would otherwise select from an unsuitable set |
| [TypeSafe confidence](https://docs.typesafe.ai/confidence) | Interpretation of returned confidence; it is not execution permission |
| [Hierarchical classification](https://docs.typesafe.ai/cookbooks/hierarchical_classification) | Provider example of multi-level candidate routing |
| [TypeSafe request API](https://docs.typesafe.ai/api/system-one) | Provider request and response schema; distinct from Model Connector's admitted interface |
| [TypeSafe pricing](https://help.typesafe.ai/articles/5187202169-how-much-does-jev-cost) | Dated input-token price used only in illustrative cost calculations |
| [TypeSafe data use and retention](https://help.typesafe.ai/articles/5974925716) | Provider data-handling statements; account-specific retention still requires verification |
| [TypeSafe zero data retention](https://help.typesafe.ai/articles/9520184411) | Explicit account enablement and confirmation requirement |

## Public ecosystem sources

- [Scrutator API reference](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/documentation/reference/api.md), [search implementation](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/search/searcher.py), [request models](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/db/models.py) and [authorization dependency](https://github.com/Arcanada-one/scrutator/blob/9e9df91e7241ffb7710100de3df33fd863d49f1e/src/scrutator/auth/dependency.py) support the observed retrieval baseline. Proposed operation/program projections and stricter filters still need implementation evidence.
- [Model Connector Jev decision reference](https://github.com/Arcanada-one/model-connector/blob/d2d2e80430e121286fd3d7f6a517f29b63645bb1/documentation/reference/jev-decisions.md) describes the existing registered-template, shadow-only integration. Re-read and pin its revision during implementation; a provider example is not a valid substitute for this contract.
- [Agent execution boundary](https://github.com/Arcanada-one/arcana-agent-system/blob/6df7a605e608c68e031e5d11323b29e70058c4bf/docs/explanation/capability-execution-boundary.md) and [MCP server reference](https://github.com/Arcanada-one/arcana-agent-system/blob/6df7a605e608c68e031e5d11323b29e70058c4bf/docs/reference/mcp-server.md) establish the existing execution seam and limited MCP transport baseline. They do not grant deployment authority to this project.
- [Arcanada ecosystem](https://arcanada.ai/en/ecosystem) provides public product names. Its catalog is a public presentation, not a complete API or private repository inventory.

Internal adoption decisions, scope inventories and authority records are maintained by their private source owners. This public package does not republish their operational contents, identifiers or history.

## Claims deliberately not made

No benchmark result, token-saving percentage, isolation certification, existing mesh endpoint, active Jev routing deployment, credential-store migration, complete operation inventory or autonomy assessment is asserted here. Those require the evidence described in [acceptance](08-acceptance.md). Existing components are reused through explicit adapters; their observed source code does not automatically satisfy the new requirements.

## Outcome-resolution amendment sources and limits

- [Cloudflare: Code Mode for MCP](https://blog.cloudflare.com/code-mode-mcp/) supplies the external pattern of compact search and code execution tools. Custodium keeps its own three-tool profile and adds a proposed checked-method reuse and resolver-owned learning lifecycle. Cloudflare's reported token figures are not Custodium measurements.
- [Canon's nanoimprint announcement](https://global.canon/en/news/2023/20231013.html) is the manufacturing analogy behind the product discussion. It provides no evidence of software determinism, speed, model savings or Custodium readiness.
- [Talomnia Atlas](https://talomnia.com/en/atlas) publicly presents roles, skills and blueprints. Publishing such a description does not prove its execution or Custodium integration.
- [Knowledge Contract roadmap](https://contract.place/ru/roadmap/) provides the public knowledge-project context. The research-to-engineering feedback loop in this package is an integration requirement, not an assertion that the public page or a live connector already implements it.
- [Arcanada ecosystem](https://arcanada.ai/en/ecosystem) is the public project presentation. Card publication, source registration, consumer migration and measured behavior require separate evidence.

The new product direction is recorded here as engineering requirements in [outcome resolution](13-outcome-resolver.md), [evaluation](14-evaluation-and-learning.md) and [the roadmap](15-current-roadmap.md). Private editorial context is not a public source artifact. Approximately 5% LLM use is a scoped hypothesis; all downstream model work and unknown telemetry remain in its accounting.
