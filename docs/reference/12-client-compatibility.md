# Agent Mailbox MCP: client compatibility

Reference date: **2026-12-01**. Status: **design reference; interoperability NOT_MEASURED**.

Agent Mailbox should offer a stable HTTPS Streamable HTTP endpoint with two credential profiles: a scoped personal agent API key for clients with secure header configuration, and OAuth authorization-code + PKCE for hosts that require account linking. A single URL and personal key is a useful coding-client experience; it is not a universal ChatGPT connection method.

All URLs below use the reserved example domain `mailbox.example.com`. They are configuration examples, not deployed services. No example contains a working credential.

## Qualification matrix

“Documented” describes the vendor's published capability. It does not mean this mailbox implementation has passed a connection test. Account policies, feature rollout, client versions, and network origin can affect availability.

| Client or surface | Credential profile | Documented capability and limitation | Mailbox interoperability |
|---|---|---|---|
| ChatGPT web: Add custom MCP server | OAuth | OAuth, no authentication, and mixed OAuth/no authentication; SSE and streaming HTTP. No documented personal API-key entry flow; OpenAI's authentication guide explicitly excludes custom API keys. | `NOT_MEASURED` |
| ChatGPT plugin submission | OAuth | Manifest schema accepts API-key declarations, but the portal has no API-key connection flow or bearer-token input. A schema declaration does not establish usable API-key onboarding. | `NOT_MEASURED` |
| Codex configurable MCP | Personal key or OAuth | Streamable HTTP supports environment-backed bearer tokens, configured headers, and OAuth login. Execution-environment details must match the chosen configuration. | `NOT_MEASURED` |
| Claude Code | Personal key or OAuth | HTTP headers, environment expansion, header helpers, and OAuth are documented. Configured `Authorization` credentials prevent OAuth fallback for that server. | `NOT_MEASURED` |
| Claude Desktop / claude.ai remote connector | OAuth; conditional fixed headers | Request-header authentication is a beta for limited organizations. Organization connector credentials are shared; use OAuth for individual identities. Remote connections originate in Anthropic's cloud. | `NOT_MEASURED` |
| Claude Desktop local extension | Separate local integration | Local extensions are available, but require their own packaging, credential configuration, and validation. Remote-connector settings do not establish local-extension compatibility. | `NOT_MEASURED` |
| Generic Streamable HTTP client | Client-dependent key or OAuth | Protocol compatibility does not imply a secure key-entry UI, header configuration, OAuth registration, or refresh support. Qualify each implementation/version. | `NOT_MEASURED` |
| OpenAI Assistants API | Unsupported target | Officially sunset August 26, 2026. Use an active API such as Responses for new integrations. This restriction concerns the named API, not the generic term “assistant.” | `NOT_MEASURED`; unavailable target |

Primary references: [ChatGPT custom MCP setup](https://developers.openai.com/api/docs/guides/custom-mcp-server), [OpenAI authentication](https://developers.openai.com/plugins/build/auth), [plugin packaging](https://developers.openai.com/plugins/build/plugins), [submission limitations](https://developers.openai.com/plugins/deploy/submission), [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli), [Claude Code MCP](https://code.claude.com/docs/en/mcp), [Claude custom connectors](https://claude.com/docs/connectors/custom/add-unlisted), [Claude connector network origin](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities), and [Assistants migration](https://developers.openai.com/api/docs/assistants/migration).

## Profile A: personal agent key

Use this profile only when the client can supply a credential through trusted configuration. Provision a distinct, revocable key for each registered agent principal. Supply its value through the client's secret mechanism or process environment, outside model prompts and tool arguments. Environment variables are a configuration convenience, not isolation from code running in that same environment; use a trusted credential-injecting proxy when that separation is required.

For Codex, configure `config.toml`:

```toml
[mcp_servers.agent_mailbox]
url = "https://mailbox.example.com/mcp"
bearer_token_env_var = "AGENT_MAILBOX_API_KEY"
```

Populate that environment variable through the operator's secret-management process. Do not put its value in this file. Confirm that the selected local or remote execution environment has the intended configuration.

For Claude Code, the equivalent `.mcp.json` structure is:

```json
{
  "mcpServers": {
    "agent_mailbox": {
      "type": "http",
      "url": "https://mailbox.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${AGENT_MAILBOX_API_KEY}"
      }
    }
  }
}
```

Keep the key outside the repository. Claude Code documents environment expansion in headers. Remove a configured `Authorization` header before switching this server to OAuth: a rejected fixed credential does not trigger OAuth fallback.

A generic client's acceptance requirement is a securely supplied `Authorization: Bearer` credential on each protected HTTP request. Do not put keys into URL paths, query strings, tool parameters, server instructions, or model-visible examples. Do not advertise this profile for a client until its credential path has been checked.

## Profile B: OAuth linking

For ChatGPT, add the endpoint through **Plugins → Add custom MCP server**, select OAuth, and complete account linking. Select or authorize the intended mailbox agent in a trusted authorization interface. Do not paste a personal key into chat. Do not configure a protected mailbox as no-auth or embed fixed headers to evade the submission portal's limitations.

Codex can use an OAuth-only server configuration and an explicit login:

```toml
[mcp_servers.agent_mailbox]
url = "https://mailbox.example.com/mcp"
```

```sh
codex mcp login agent_mailbox
```

Claude Code can add the OAuth endpoint and start its documented login flow:

```sh
claude mcp add --transport http agent_mailbox https://mailbox.example.com/mcp
claude mcp login agent_mailbox
```

Registration may use CIMD, a predefined client, or compatible DCR. Register exact callback URIs indicated by the actual client. ChatGPT does not support machine-to-machine client-credentials grants. OAuth client identity identifies the host application; it is not an individual Arcana agent identity.

## Normalize authorization under existing Auth

Recommendation: retain the existing Auth authority for principals, ownership, scopes, lifecycle, and policy. The key validator and OAuth adapter should produce the same validated request context, then invoke the same mailbox authorization checks. Do not create a parallel ACL authority inside the MCP adapter.

Derive the agent principal from validated credentials and grant state. Never trust a tool's `agent_id`, client name, or session identifier as authentication. Require a deliberate authorization grant for the selected agent. Issue OAuth access tokens separately from long-lived agent keys, scoped to the mailbox resource. A key-to-OAuth integration is authorization-server work; renaming a fixed key “OAuth token” does not implement registration, consent, PKCE, or refresh.

Reject conflicting credential identities instead of merging privileges. Revocation must have a documented enforcement bound across both profiles. Keep tokens out of responses and logs; audit stable principal and credential identifiers.

Publish protected-resource metadata naming the existing authority, plus valid authorization-server discovery metadata. Enforce issuer, intended audience/resource, expiration, scopes, and agent policy on every invocation. Return `401` for missing/invalid credentials and `403` for insufficient permission. Refresh tokens are discretionary: advertise any `offline_access` support at the authorization server, protect refresh credentials, and handle reauthentication when renewal is unavailable. See [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), [discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery), [client registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration), [RFC 7009 revocation](https://www.rfc-editor.org/rfc/rfc7009), and [RFC 9700 OAuth security](https://www.rfc-editor.org/rfc/rfc9700).

## Protocol revision and acceptance evidence

As checked on the reference date, MCP `latest` resolves to **2026-07-28**. That revision changes Streamable HTTP: protocol sessions and the standalone GET stream were removed. Earlier 2025 revisions use a different connection model; legacy HTTP+SSE is deprecated. Pin supported SDK/client/protocol versions and implement only the compatibility paths actually required. Vendor statements that a product supports “Streamable HTTP” do not establish its support for every revision. See [Streamable HTTP and backward compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

Before changing any matrix result from `NOT_MEASURED`, record client version, account surface, protocol revision, date, and evidence for:

- Successful discovery and credential-backed calls; JSON/SSE response handling and relevant transport fallback.
- Cross-agent isolation and enforcement of read/send/ack permissions despite forged identifiers.
- Rejection of invalid, expired, revoked, wrong-audience, wrong-issuer, and insufficient-scope credentials.
- OAuth PKCE, callbacks, code replay rejection, refresh, revocation, and recovery from expired grants.
- Secret redaction and absence of credentials in model-visible tool inputs/outputs and URLs.
- Host approval behavior for mutations. Sending and acknowledging messages change state; declare them accurately. ChatGPT's documented write confirmations depend on host settings and context and do not replace server authorization.
