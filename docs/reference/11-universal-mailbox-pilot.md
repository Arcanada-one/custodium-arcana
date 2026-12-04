# Custodium v1.1 implementation specification: universal mailbox MCP first pilot

Status: version 1.1 implementation specification; deployment and interoperability are unverified. This document is not implementation, runtime evidence, native task state, or a new authority. Date: 2026-12-01. Native Muneral task ID: `NOT_MEASURED`. Cost: `NOT_MEASURED`. Runtime acceptance: `NOT_MEASURED`.

## 1. Baseline and narrowly changed sequence

Baseline: the version 1.0 technical specification, architecture, delivery plan and acceptance suite in this repository. Version 1.1 changes only the first-pilot sequence and the mailbox-specific contracts below; all inherited security and execution requirements remain in force.

The first Custodium pilot SHALL be a universal MCP admission and execution surface for the admitted mailbox producer. Its coverage domain is every admitted collective, galaxy and project space represented by the registered Git mailbox repositories and existing cross-mailbox routes. Universal means one consistent contract, identity resolution and namespace policy across those routes; admission remains explicit and deny-by-default. It does not mean every authenticated caller can enumerate all destinations, read all inboxes or send on every route.

The pilot SHALL support both bounded authorized reads and actual message submission, delivery reconciliation and explicit processing acknowledgment. Narrow external mailbox access and message-send acceptance move into the first pilot. The broad optional external edge, other application writes, higher-risk actions and ecosystem-wide migration retain their later gates. A read-only demonstration cannot close the universal mailbox pilot; a mock receipt cannot close actual producer integration.

Preserved authorities: Auth Arcana owns identities, PATs/personal API keys, M2M credentials, memberships and delegation; deterministic policy owns permission decisions; CapabilityExecutor mediates all target calls; the mailbox producer and its existing contracts own mailbox records and state; Muneral owns native task lifecycle. Scrutator retrieves both method descriptors and approved programs first. Jev remains optional. When retrieval returns operations without a reusable program, a permitted direct typed call remains available under its admitted contract. A missing composition follows the resolver-owned development and admission route in [outcome resolution](13-outcome-resolver.md); the requesting caller is not required to generate code and does not execute unchecked source. General resolver/worker integration remains target behavior; this paragraph neither establishes runtime support nor changes CapabilityRequest v1. This specification creates no parallel identity, task, mailbox, role, or credential issuer.

## 2. Producer qualification and admission barrier

An existing MCP/REST transport or personal credential feature does not establish multi-collective isolation. Before federation admission, qualify server-owned namespaces, scoped credential lifetime, parent-reply visibility, consumer cursors and durable delivery against the actual producer. Record exact implementation revisions and security evidence in the restricted integration record.

Every lookup, count, uniqueness constraint, message, thread, outbox row, dedup record, receipt, event, attachment, broadcast and task reference needs an effective namespace or an explicitly authorized administrative purpose. No new cross-boundary principal may enter a global unisolated surface. Existing privileged access must not become the default grant for new keys.

Normalize OAuth context from a validated issuer/client/subject binding and current grant. Client identity alone cannot distinguish people; equal subjects from different issuers cannot collapse identity. A refresh may change a grant token without creating a new unrelated principal. Preserve the identity authority and coordinate existing producer work rather than adding a second authentication implementation. Source review is distinct from deployed behavior and exercised client interoperability.

## 3. Verified scope model

The following are policy dimensions, not new identity records. Use canonical IDs from existing authorities; names and display aliases are not authorization. The producer contract SHALL pin the actual namespace encoding. A proposed logical path is `galaxy/{galaxy_id}/space/{space_id}/collective/{collective_id}/mailbox/{mailbox_id}`; do not adopt it as canonical until producers validate hierarchy, shared membership and existing identifiers. A route may explicitly connect different scopes. No nesting or transitive grant is implied by the path.

| Dimension | Meaning and authority | Required enforcement |
|---|---|---|
| Galaxy | Existing federation/administrative grouping | Explicit admitted galaxy set; no implicit global visibility |
| Project space | Existing project/workspace security boundary | Verified membership/resource relation; environment and data policy remain distinct |
| Collective | Existing collective membership and routing scope | Explicit source and destination policy; collective name is insufficient |
| Agent | Auth-defined stable agent identity and delegated actor | Distinguish original subject, sponsor and effective actor; no caller-supplied impersonation |
| Workload | Auth-verified runner/client installation or service instance | Narrow audience, credential assurance and workload binding where supported |
| Session | Bounded chat/run connection context under a verified actor | Correlation and additional restriction only; a chat/session ID cannot mint authority or change agent identity |
| Mailbox/resource | Existing logical recipient, thread, message, attachment and route IDs | Per-resource check on read/write/event/result release, including a route's immutable target binding |
| Environment | Existing TEST/PROD and target binding | Distinct credentials, manifests, dedup and receipts even when IDs or epoch numbers match |

Keys MAY authorize multiple chats or assistants under an Auth-approved delegation policy; possession does not let a caller choose an unrelated agent. Distinct agents require distinct verifiable actor identities or Auth-approved explicit delegation. If a client cannot preserve the required actor binding, its profile is unsupported until a valid binding is implemented. Concurrent sessions SHALL remain isolated for private intermediate code/results while authorized inbox state remains coherent.

Cross-tenant send authority and recipient read authority are independent. A sender may submit an allowed message to a foreign destination without receiving membership, inbox listing, message bodies, event stream access or participant disclosure there. Sender-visible status is restricted to permitted metadata for its own submission. Reply capability does not imply access to the recipient's other messages or thread history. Sending to an explicitly admitted group is governed by that group's membership snapshot and fan-out policy; a display label such as “everyone” cannot expand the route.

## 4. Personal keys and client compatibility

Personal API keys SHALL be supported through the existing Auth-owned PAT/credential contract and a credential provider outside model context. The client may use a personal credential directly only in an officially supported profile, or exchange it through an Auth-approved mechanism for a bounded resource token. The mechanism and lifetime are producer decisions, not invented by Custodium. A PAT identifies its owner; an agent actor must be separately verified by delegation where required. Legacy mailbox keys require an explicit migration/translation contract and shall not constitute a new ecosystem issuer. If a legacy credential contract lacks bounded expiry or scopes, migration SHALL inventory each legacy credential owner and permitted route, assign a reviewed namespace/grant and bounded validity, then rotate or revoke under Auth control. Unmapped records/keys stay quarantined from new federation admission; do not infer a global namespace or grant from historical access. Never widen an old key merely to preserve compatibility.

Key issuance, listing, rotation and revocation stay in the credential owner's restricted administration plane. Credentials SHALL NOT appear in prompts, generated code, reusable programs, message bodies, traces, ordinary errors or examples. Credential labels/references are opaque metadata, not secret values. Rotation SHALL permit a documented overlap without enlarging scope, and revocation SHALL fence new dispatch, pending delivery attempts, resumed work, stream emission and content release under the adopted rules. It cannot erase an already delivered message.

Client support SHALL be a matrix of exact product/client version, transport revision, authentication mechanism, actor binding, connection storage, streaming/resume behavior, cancellation, approval behavior and verified limitations. Official-client documentation and an exercised profile are prerequisites to declaring any profile supported. Do not claim a ChatGPT “paste API key” UI or background wake feature without official evidence and exercised behavior. A generic standards-compliant MCP client profile may be tested separately from ChatGPT, Codex or other assistants. Clients without remote MCP or required auth are explicitly unsupported, not silently granted a weaker profile.

Official documentation reviewed on 2026-12-01 provides the following design constraints. It is documentation evidence, not tested Custodium interoperability; every row remains `NOT_MEASURED`.

| Client profile | Documented credential path and pilot decision | Evidence |
|---|---|---|
| ChatGPT custom MCP | Use OAuth for this authenticated personal-identity pilot. ChatGPT cannot present a custom personal API key. OAuth authenticates the user; verified actor delegation remains necessary. No unauthenticated downgrade. | [OpenAI authentication](https://developers.openai.com/plugins/build/auth), [custom MCP server](https://developers.openai.com/api/docs/guides/custom-mcp-server) |
| Codex CLI | Streamable HTTP supports `bearer_token_env_var`, `env_http_headers` and OAuth. A supported environment-based personal credential stays outside model context; test exact version and actor binding. | [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) |
| Claude Code | Remote HTTP supports headers/environment credential configuration and OAuth. Pin the exact configuration/version, avoid inline secret examples, and test identity and reconnect behavior. | [Claude Code MCP](https://code.claude.com/docs/en/mcp) |
| Claude remote connector | Request headers are a conditional limited beta intended for a shared organization credential. Use OAuth when each person needs individual identity; shared headers cannot stand in for distinct personal subjects. | [Claude custom connector](https://claude.com/docs/connectors/custom/add-unlisted) |

The personal-key requirement is met through compatible clients and Auth-owned credential services; it does not imply a universal API-key entry UI across products. No Assistants API compatibility is asserted.

Pin the audited legacy SDK/protocol profile and its supported HTTP/SSE behavior. The latest MCP revision `2026-07-28` has materially revised Streamable HTTP semantics relative to older SDK profiles and requires a separate compatibility decision and conformance tests; an existing `/mcp` route or shared transport name proves neither latest-revision conformance nor interoperability. [MCP versioned transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) is the protocol reference; negotiate only explicitly supported revisions and fail clearly on unsupported ones.

## 5. Capability and discovery delta

Reuse `custodium.discover` search/describe and `custodium.execute` run/reuse/status/resume/cancel, and the existing typed invocation route. Mailbox operations are registered producer capabilities, not an alternate MCP bypass. Logical operation families to bind to actual producer IDs are: scoped recipient resolve, authorized inbox list/read, thread read, send/reply, own-submission status, explicit processed acknowledgment and scoped event resume. Do not assert that these names are existing APIs. Archive/history retrieval, attachments, bulk fan-out and broadcast require separately bounded contracts and grants; they are not implicit in basic send.

Discovery SHALL restrict metadata before body retrieval/reranking. Recipient resolution may return only authorized destination handles and bounded disambiguation fields. Fully qualified canonical recipients are preferred. Resolve aliases against the current authoritative directory and route registry, then bind the result to namespace, resource, environment, routing revision and expiry. Multiple eligible recipients return ambiguity; no approximate name, nearest-neighbor match, old cached alias or model inference selects a recipient for a consequential send. Re-resolve/revalidate at dispatch when stale. A route change must not silently retarget an already admitted submission.

A reusable program for a send or reply pins operation and route constraints and declares effects. Reuse still checks current actor, recipient, content release rules and exact resources. A mailbox read followed by foreign send retains whole-run taint, including implicit control flow; the destination must satisfy all observed source constraints. Permitted send authority alone does not declassify an inbox's content. Exact authorized lookups and suitable retrieval SHALL work without Jev. A method-only result supplies bounded operation contracts for permitted direct typed invocation. If the requested composition has no admitted program, the resolver-owned route in [outcome resolution](13-outcome-resolver.md) arranges authorized candidate development and admission; unavailable or unauthorized delegation yields the applicable explicit outcome. Method discovery SHALL NOT force an additional server LLM call or grant permission to execute unchecked source.

## 6. Canonical envelope and independent state machines

Preserve the producer's canonical envelope and legacy fields. The contract mapping SHALL account for stable message ID, source and recipient namespace/ID, authenticated sender/actor provenance, payload/content type, bounded body/attachment references, canonical creation time, thread ID, `in_reply_to`, correlation/trace references and any existing routing/priority/archive metadata. Do not replace existing authoritative IDs with a second mailbox identity. If legacy identifiers collide across namespaces, preserve the original and expose a namespaced canonical reference with a lossless mapping. An external ID or agent-written sender field cannot override authenticated provenance.

Threads and replies SHALL preserve participant and namespace rules. A reply binds an accessible parent and allowed route. Check parent namespace and current visibility BEFORE inheriting thread, channel, participant, sender or routing metadata, creating linkage, or deciding a target. Parent existence alone is insufficient. An inaccessible parent must produce a non-enumerating refusal without metadata inheritance or body disclosure. Sensitive source-audit reproduction belongs in restricted evidence; this document states the required behavior. A cross-collective thread does not automatically merge inboxes or grant full history. Per-recipient delivery records preserve actual group fan-out outcomes. A thread ID by itself is not a read capability.

Three distinct records SHALL remain distinct:

| Record/state | What it proves | What it does not prove |
|---|---|---|
| Custodium execution receipt | Admission, versions, actor, attempted/observed effect, scoped result and reconciliation state | Recipient mailbox delivery or independent task acceptance without corresponding target evidence |
| Mailbox submission/delivery receipt | Durable acceptance of one envelope, and separately target-confirmed per-recipient delivery/rejection/expiry | Human/agent read, processing, comprehension or successful work |
| Explicit processing acknowledgment | Authorized recipient actor asserts a defined processing milestone, bound to message and acknowledgment version | Truth or completion of external task work without native target/verifier evidence |

Define submission `ACCEPTED`, `REJECTED`, `UNKNOWN`; per-recipient delivery `PENDING`, `DELIVERED`, `REJECTED`, `EXPIRED`, `UNKNOWN`; and optional processing `UNACKNOWLEDGED`, `ACKNOWLEDGED` with a producer-defined milestone. These proposed states must map losslessly to existing native states or evolve their schema; they are not a parallel authoritative ledger. `DELIVERED` requires target evidence of durable recipient availability. Transport socket completion and MCP success do not equal delivery. Returning/listing/streaming a message does not automatically mark it processed. Acknowledgments are idempotent, attributable and independently authorized. They do not close Muneral tasks.

## 7. Durable send, outbox, deduplication and uncertainty

Admission atomically records immutable intent, authenticated actor, namespace, resolved recipient/route binding, contract/policy references, intent fingerprint and idempotency reservation before effects. The mailbox producer's transaction or an admitted durable outbox protocol SHALL atomically couple submission state and dispatch intent. A gateway journal alone is insufficient if a crash can create an untracked target message. Each recipient dispatch is owned by a fenced worker; completion and durable status survive ingress retries, worker crashes and ownership transfer. Internal infrastructure events are not an additional application route.

Dedup scope includes source tenant/namespace, environment, immutable target/account binding, operation, and applicable sender identity semantics. Bind the fingerprint to recipient set, reply/thread references, content digest and effect-relevant options. Identical retry returns the original authorized status; changed intent with the same key returns `IDEMPOTENCY_CONFLICT`. Independent destinations must not collide. Group fan-out retries only unresolved permitted recipients under the same logical submission, preserving partial outcomes. Do not claim global exactly-once delivery without target support and evidence.

A timeout after possible target acceptance SHALL persist `UNKNOWN`. Reconcile through target idempotency/message lookup or independent target evidence before retry. Missing lookup, late response or lost worker lease does not prove failure. Pending outbox work SHALL recheck revocation, membership, route/version fence and source-content release restrictions before each attempt. Controlled route/contract cutovers require the adopted target-side fence or complete durable permit-drain protocol; an unresolved old send blocks incompatible cutover. Cancel stops subsequent eligible work and reports any already applied or uncertain delivery; it is not message recall.

Numeric retention bounds are deployment gates: message/body retention, archive policy, event replay horizon, delivery and acknowledgment evidence, outbox retry horizon, dedup horizon, tombstones, audit retention, attachment TTL, maximum attempts/backoff and dead-letter handling SHALL be configured and documented. No unbounded defaults. Dedup/tombstone retention SHALL cover every admitted retry/replay horizon and maximum delayed dispatch interval; once that protection expires, stale retries must fail with an explicit expiry rather than become a fresh effect. Legal/owner archival obligations stay with the mailbox owner. Retention expiry cannot fabricate terminal failure for an unresolved effect; preserve minimal protected uncertainty evidence or block/reconcile the affected submission under an explicit owner procedure.

## 8. Events and responsiveness

An existing unread-consumption method may advance a cursor; it is a state-changing consumption operation, not a processing acknowledgment. A non-destructive inbox read, unread consumption, stream delivery and explicit processing acknowledgment SHALL have distinct semantics and capability effect declarations. Choose and publish a cursor ownership policy: independent per-consumer subscriptions are required for multiple chats/assistants that must each receive messages; a shared agent cursor is permitted only when explicitly configured as competing-consumer delivery, with atomic advancement/claims and documented loss/replay behavior. Opening another chat must not silently consume another chat's unread state. Bind consumer/subscription identity through verified context and scoped grants rather than a caller-controlled global cursor key. Migration SHALL preserve existing cursor position under an explicit namespace and owner mapping; it must not mark historical delivery as processed.


The producer SHALL expose authorized cursor-based catch-up and bounded push delivery (SSE where the pinned client profile supports it). Bind cursors to namespace, actor/grants, environment, stream filter and retention epoch; an opaque cursor is not a grant. Recheck authorization before each event body release and terminate/restrict streams after revocation. Foreign events, hidden counts and guessed IDs SHALL not leak through offsets, shared fan-out or error details. Cursor expiration returns an explicit reset/reconciliation requirement and an authorized snapshot strategy; it does not silently skip messages. Duplicate and out-of-order delivery within the documented profile is tolerated by stable event IDs and dedup.

Use an atomic outbox for state-change events, monotonic cursor semantics within the declared partition, bounded queues and explicit backpressure/reconnect behavior. Delivery status and processing acknowledgment events remain distinct. Client reconnect uses the last accepted cursor and bounded exponential backoff with jitter; no busy polling, unbounded connection retries or recursive agent loops. Measure message accept-to-visible latency, event lag, reconciliation duration, rate/size limits and concurrent cross-collective callers on declared hardware. Numeric targets require measured agreement; this specification does not assert latency achievements.

An in-memory notification task does not establish durable event delivery. Implement notification delivery through an admitted durable outbox, retries and reconciliation before claiming reliability. Preview content is a data release even when truncated (including any configured bounded preview); apply current destination authorization, classification, redaction and configured limits before forming or sending it. Agent-supplied message/user payloads SHALL NOT choose arbitrary webhook endpoints, redirects or raw authentication headers. Bind an approved destination identifier and audience to a reviewed adapter; retrieve its credential through the vault/secret lease plane. Notification configuration and credentials remain restricted control-plane operations, not fields in message content. Test denial of unregistered destinations and leakage through previews/errors.

A live stream reaches a connected client under its supported lifecycle. MCP/SSE alone SHALL NOT be described as guaranteed wake-up, automatic execution or notification of an idle/closed assistant chat. Such behavior requires a separately authorized scheduler/runtime/notification integration and its own evidence. The server can preserve queued messages while a client is absent; it cannot promise the chat will run.

## 9. Legacy Git mailbox bridge and cutover

Inventory every admitted the registered Git mailbox repositories and cross-mailbox route; retain authoritative envelope fields, message IDs, thread/reply links, recipient semantics, timestamps, archive locations and processing conventions. Record unrecognized fields and do not silently drop them. Preserve archive handling: archived records remain archived and accessible only under native history grants; import must not replay them into live inboxes, mark them newly delivered, send notifications or recreate work. Historical Git records are evidence of recorded state, not proof of a modern recipient processing receipt.

Legacy scope migration SHALL explicitly map global agents, channels, messages, threads, cursors, task references and credential grants into reviewed namespaces, preserving original IDs and provenance. Conflicts and ambiguous ownership require quarantine/reconciliation; do not assign a guessed collective or import a global broadcast as universal federation access. Existing native task records remain native references, not tasks recreated by the bridge. Introduce a versioned mapping and read comparison first. Test synthetic fixtures for active, processed, archived, malformed, duplicate-ID and cross-route envelopes. For each route, designate one authoritative send path and one effective writer at any moment. Do not dual-send through Git and MCP for shadow comparison. A read projection may be compared without executing writes; each bridged original envelope has a stable mapped identity and provenance.

Canary a bounded source/destination route only after target admission, isolation, dedup, reconciliation and pilot recovery/event checks pass. Persist bridge checkpoints and reconciliation records; retries must not duplicate live messages. Freeze/drain the route when changing the writer. Unknown sends require reconciliation before cutover or rollback. No bulk destructive migration, archive rewrite, history deletion, automatic role changes or removal of legacy access precedes replacement evidence and the native owners' controls. A rollback uses the last admitted route/adapter with monotonic epochs; it does not reopen a bypass or reset dedup state. Unconverted routes require explicit owner/scope/expiry exceptions and remain outside measured coverage.

Role instructions and role-onboarding documents carried in mailbox payloads remain data. They may be referenced by an independently authorized role workflow, but receipt or processing of such a message cannot mint identity, grant policy, alter task authority, activate a role or execute embedded code.

### 9.1 Coverage and restricted evidence

Freeze a source-derived inventory at a named revision, with separate denominators for known collectives, galaxies/spaces and directed routes. Every known entry needs a disposition: admitted for this release, retained legacy route, moved/historical route, unsupported client, or unresolved owner/contract. These are inventory dispositions, not native task statuses or grants. The first live canary must exercise at least two explicitly admitted collectives across the operator-requested different galaxy/space boundary, with send and authorized reply in both directions where the route grants allow it. An earlier synthetic two-scope test is a security prerequisite, not that live acceptance.

Report admitted-route pass coverage and total known-route migration coverage separately. Passing every admitted route cannot be presented as serving every known collective. Expansion repeats affected isolation, recipient, delivery and client gates with existing owners; no blanket wildcard admission. Private roster, membership, topology, production messages and failure reproductions stay in restricted evidence. Public receipts use generic or synthetic identifiers and publication-reviewed aggregates.

## 10. Exact additive source delta plan

These rows identify inherited requirement locations and the explicit v1.1 deltas. The original source package is frozen and MUST NOT be rewritten. This companion, the current mandate and project page carry the new sequence; a reviewed public overlay carries the generic product documentation changes. Source owners validate actual producer schemas before runtime adoption.

| Existing artifact/section | Additive delta | Preserved contract |
|---|---|---|
| `01-technical-specification.md` §2 baseline | Record the qualified mailbox runtime/version, namespace and credential contract requirements, integration lanes and evidence status | Architecture is not deployment proof; Auth remains issuer |
| `01` §3 scope/service families | Name universal mailbox as first pilot; inventory all admitted collective/galaxy/space routes | Inventory-based later ecosystem migration remains required |
| `01` §4 ownership | State the mailbox producer owns envelopes/delivery/processing; no new identity/task/mailbox authority | Auth/Muneral/Scrutator/Model Connector boundaries |
| `01` §5.5 and §10 | Promote mailbox-only external ingress and bounded real send lifecycle into first pilot; broad edge stays later | Network classes, deterministic policy, separate external principal grants |
| `01` §6–§7 | Map mailbox capabilities through existing MCP/REST/SDK and CapabilityExecutor; add versioned scoped envelope/receipt/cursor references | Two primary tools and typed invocation converge before admission |
| `02-architecture.md` §2.1–§3 | Add mailbox-specific admitted ingress, stable actor binding, namespace policy, recipient resolution, result/event release | Same admission, registry, executor and target-side fences |
| `02` §6 durable execution | Add producer transactional outbox, per-recipient state, delivery/processing separation, dedup/UNKNOWN/reconciliation | Original journal/recovery/effect semantics and run taint |
| `06-integration-inventory.md` | Add route-level mailbox coverage denominator with source/destination scope, owner, current writer, bridge/archive behavior and evidence | No unsupported repository-count coverage claim |
| `07-delivery-plan.md` objective/packages/graph/waves/autonomy | Replace generic first read-slice closure with universal-mailbox first-pilot gates; add namespace isolation, client evidence, bounded mailbox ingress and send acceptance before pilot closure | Later broad external edge, other reversible/high-risk writes, recovery and migration still gated; autonomy remains NOT_MEASURED |
| `08-acceptance.md` | Append matrix below and pilot-specific performance/economic corpus; require real target receipts | Existing security, taint, retrieval, effect, cutover and independent-verification scenarios remain mandatory |
| `specifications/delivery-graph.json` | Add revisioned pilot graph with exact edges represented below; migrate references consistently | Design dependencies do not grant authority or create task state |
| `specifications/` schema sources | Add or extend producer-owned references for namespace, recipient binding, delivery/processed receipt, outbox event and cursor semantics | Existing envelope IDs, strict versions, contract digests and compatibility |
| `09-sources.md` and client docs | Add official client protocol/auth evidence, pinned versions and tested limitations | No invented API-key UI, readiness or idle-chat wake claims |

Any section-level wording implying external ingress necessarily waits until broad operations completion must receive an explicit mailbox-only exception. Avoid leaving a contradictory P2 dependency in machine-readable graph while prose calls the mailbox first. No early admission for any unisolated global implementation follows from reprioritization.

## 11. Additive acceptance matrix

All rows start `NOT_MEASURED`. A release claim requires exact code/policy/schema/runtime/client identities, redacted commands/results, synthetic fixture provenance and independent acceptance. Existing baseline requirements still apply.

| Design requirement | Required scenario and expected result | Evidence/gate |
|---|---|---|
| `pilot.scope_inventory` | Enumerate every admitted collective/galaxy/space and existing cross-mailbox route, including exceptions and archive routes | Producer-owned denominator; unadmitted routes explicitly excluded |
| `mail.namespace_isolation` | Agents in different namespaces guess IDs, query inboxes/threads/counts/broadcasts/tasks, reuse cursors and collide IDs | No foreign data or metadata; namespace-aware DB constraints and authorization traces; blocks new cross-galaxy credentials |
| `mail.subject_binding` | Two OAuth users share a client ID; same subject exists at two issuers; requests forge actor/session/grant fields | Validated issuer/client/subject/grant context, distinct actors, no escalation; existing producer authentication-lane reconciliation evidence |
| `mail.personal_keys` | Auth-issued personal credential is used by authorized assistants in separate chats; wrong audience/key, undelegated actor and revoked key are attempted | Positive per-client receipts and zero forbidden downstream calls; no secret in model-visible surfaces |
| `mail.revocation_race` | Revoke during queue, reconnect, result streaming and before delayed outbox dispatch | New effect/release stopped under current fence; prior/UNKNOWN effects reported accurately |
| `mail.client_profiles` | Exercise exact supported products/versions through officially documented authentication and transport | Official primary-source references plus client fixtures; unsupported profiles explicit; no invented UI |
| `mail.discovery` | Authorized unique program, methods-only intent, hidden foreign recipient and ambiguous alias | Scrutator program/method behavior, zero mandatory Jev/generation, no hidden body retrieval or guessed recipient |
| `mail.cross_send_read` | A can send to B; A lacks B-inbox membership; B replies under a bounded thread route | Actual send/reply succeeds; B inbox/history/count/stream remains denied to A |
| `mail.reply_visibility` | A reply references an inaccessible or foreign parent | Refuse before linkage or metadata inheritance; non-enumerating error and no body disclosure; restricted evidence retains source-specific reproduction |
| `mail.consumer_cursors` | Two independent chats consume unread messages; an explicitly configured competing-consumer profile races advancement | Independent subscriptions each receive their authorized events; shared cursor behavior is deliberate/atomic; unread consumption never counts as processing acknowledgment |
| `mail.notification_binding` | A preview contains restricted content or user payload supplies endpoint/redirect/raw auth fields | Current release policy applied; unapproved destination denied; vault-bound credentials absent from message/model/log surfaces; durable outbox recovery verified |
| `mail.legacy_scope` | Legacy global IDs/keys/cursors collide or lack a reviewed owner/grant | Explicit lossless mapping or quarantine; no inferred global access, fabricated expiry, archive replay or duplicated native task |
| `mail.canonical_envelope` | Legacy/new reply and thread cross a scoped bridge; conflicting legacy IDs and unknown fields occur | Lossless stable mapping, provenance and field preservation, no new authoritative mailbox identity |
| `mail.send_real` | Two admitted collectives in different galaxies/spaces exchange a canonical message and reply | Actual producer acceptance and target delivery evidence; no HTTP-only or mock closure |
| `mail.receipts` | Read/stream a message without acknowledging; later recipient acknowledges twice | Delivery and processing remain distinct; one idempotent attributable acknowledgment; no native task closure |
| `mail.outbox_atomicity` | Crash before/after intent commit, target accept, receipt commit and event publication | No untracked send, no lost committed dispatch, bounded fenced recovery, correct partial/UNKNOWN states |
| `mail.dedup` | Concurrent replicas retry equal keys; reuse key with changed body/recipient/reply; equal keys in separate target/environment scopes | One logical effect under target contract, conflict on changed intent, independent correct effects across scopes |
| `mail.unknown` | Target accepts then loses response; reconciliation unavailable; worker lease expires | UNKNOWN persists, no blind resend or false terminal result; cutover remains blocked where old send can act |
| `mail.fanout` | Group membership changes during partial delivery/retry | Pinned admitted recipient semantics, per-recipient outcomes and explicit authorization, no newly inferred recipients |
| `mail.flow_control` | Confidential inbox read influences encoded content or branch-only send to another collective | Whole-run taint denies unauthorized release even if send itself is allowed |
| `mail.events` | Drop/duplicate events, reconnect, expire cursor, revoke stream, overload queue | Scoped replay/reset, stable IDs, explicit backpressure, no leaks or busy polling |
| `mail.retention` | Reach configured TTL/attempt limits and replay after dedup horizon; archive contains old live-looking records | Bounded stores, no stale retry becoming new effect, uncertainty preserved safely, no archive replay |
| `mail.bridge` | Compare reads, canary one route, retry checkpoints, change writer and roll back with UNKNOWN present | Single send path, no dual-send/destructive archive changes; admitted rollback and monotonic fencing |
| `mail.role_data` | Envelope includes role instructions, task commands or code | Data retained as data; no automatic role grant, task mutation or code execution |
| `mail.fast_path` | Repeated authorized message workflow uses a compatible approved program; unrelated API changes | Program reuse with zero generation/classifier; targeted invalidation and current authority checks |
| `mail.responsiveness` | Concurrent active clients across admitted routes; target/API/index faults; absent chat | Measured p50/p95/p99 acceptance-to-delivery/event lag, cost and recovery; no claimed idle-chat wake |
| `mail.authority_outage` | Auth/current policy or contract authority fails during queued send, streaming, resume or reconciliation | No new protected effect or disclosure; preserve restricted UNKNOWN/evidence safely, then reauthorize before recovery; index-only outage may retain authoritative exact resolution |
| `mail.coverage` | Frozen inventory includes admitted, legacy, moved and unresolved routes; an admitted subset passes | Every known entry has a source-backed disposition; separately report known/admitted denominators; live cross-boundary canary and per-profile evidence are explicit |
| `mail.first_pilot_close` | All mandatory read, real-send, isolation, client, recovery and bridge gates reviewed together | Independent bounded pilot acceptance; broad external readiness remains unclaimed |

## 12. Dependency DAG and unresolved producer contracts

Read-only bridge inventory and mapping may begin early. Any bridge write canary, cutover or rollback trial MUST wait for the pilot recovery/event checks; the graph therefore includes `pilot-recovery-events -> legacy-bridge`.

The accompanying `specifications/mailbox-pilot-delivery-graph.json` is a design DAG. IDs are design package identifiers, not Muneral tasks. The first pilot needs a narrow operations/recovery proof; broad operations and external exposure still follow. Client research can run with source inventory but must close before profile admission. Jev is not on a pilot dependency path.

```mermaid
flowchart TD
    F["Source inventory and contracts"] --> I["Auth binding and namespace isolation"]
    F --> R["Registry and private routes"]
    F --> C["Official client profiles"]
    I --> E["Guarded execution and outbox"]
    R --> E
    E --> P["Programs and Scrutator"]
    I --> P
    I --> N["Bounded mailbox ingress"]
    C --> N
    R --> N
    P --> M["MCP and typed parity"]
    N --> M
    E --> M
    M --> V["Scoped mailbox reads"]
    V --> W["Real send and reconciliation"]
    E --> W
    W --> O["Pilot recovery and event tests"]
    I --> B["Legacy bridge and archive mapping"]
    R --> B
    V --> B
    W --> B
    O --> B
    O --> G["Universal mailbox pilot acceptance"]
    B --> G
    C --> G
    G --> Z["Broader operations and migration"]
    Z --> X["Broad optional external edge"]
    P --> J["Optional Jev evaluation"]
```

Before implementation can claim admission, the native owners must resolve: canonical namespace IDs/hierarchy and membership semantics; exact the registered Git mailbox repositories/cross-route coverage; envelope/thread/reply and archive mapping; stable OAuth/PAT/delegation/legacy key contract and existing authentication work disposition; target-side idempotency/fence/lookup behavior; retention, retry and cursor bounds; required processing milestone; exact pinned client/profile interoperability evidence and separate latest-protocol qualification; expected latency/load/cost targets and independent verifier. Unknowns block only the corresponding implementation gate; they do not justify deploying a global unisolated substitute. No delivery date, demonstrated autonomy level, cost saving, completed task or production status is asserted.
