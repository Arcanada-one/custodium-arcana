# Invocation observations

Status: local capture only, 2026-12-04. Nothing here is exported, ingested by a central store or reconciled with usage data. Those parts of OBS-01 are not built.

## What is recorded

Every committed transition of the invocation ledger writes one fact to the `invocation_observations` table in the same SQLite transaction. A transition that is rolled back or lost to another holder leaves no fact, and a fact that cannot be written rolls the transition back. The table has its own sequence. It is not the catalog outbox, so invocation activity never moves `catalog_revision` or the catalog event stream.

Schema id: `custodium.invocation-observation/2`.

| Field | Meaning |
|---|---|
| `seq`, `observed_at` | Position in the observation sequence and the time of the transition. |
| `kind` | `ledger_create`, `ledger_claim` (a takeover, resume or cancel) or `ledger_update` (a write by the current holder). |
| `invocation_id`, `generation`, `state` | The invocation, its holder generation and its state after the transition. |
| `request` | On `ledger_create`: what the request was admitted against: kind, program or operation identity, revision and contract digest. Never the arguments, and never a digest derived from them. |
| `logical_steps` | Snapshot of the stored child steps: `count`, `by_state`, `by_operation` and one `items` entry per call key. |
| `from_states`, `error_code` | For a claim: the states it could take over. The error code of a failed or unknown outcome, without its message. |
| `result_present`, `result_declares_complete` | Whether a result was stored, and the result's own top-level boolean `complete`, or null when it declares none. |
| `not_observed` | The measures this fact does not contain. |

An `items` entry holds `call` (round and index of the call key), `project_id`, `operation_id`, the `contract_digest` the step was bound to, `risk_class`, `state`, `personal_binding` (whether a personal credential binding was used; never its fingerprint) and `reconciled`.

## How to read it

- **A logical step is not a dispatch.** The gateway stores one step per call key and replaces it on a retry. A resumed step may be invoked again or reconciled instead. The step count therefore does not say how many requests left an adapter. Dispatch attempts, reconciliation calls, usage, cost and elapsed time are not observed.
- **Snapshots are cumulative.** Each fact carries the whole step view at that moment. Adding the counts of several facts of one invocation counts the same step several times. Use the last fact of each invocation.
- **Success, completeness and acceptance are separate.** Invocation success, result data-exhaustion complete, and independent goal acceptance are separate. A bounded first-N goal can be accepted with complete=false when its frozen rubric, correctness and freshness checks pass; an exhaustive goal cannot be accepted from that partial result. Without independent assessment, episode acceptance is unknown. `result_declares_complete` only copies the result's own boolean.
- **Refusals before the ledger are absent.** A request refused before an invocation is created (an unknown program, invalid program arguments, an invalid input of a direct call, a stale contract digest) writes no ledger row and no fact. A child call refused after the invocation exists is recorded as a `failed` transition with zero logical steps.
- **Value-free.** Facts hold identities, digests of contracts, states and counts. Argument and result digests stay in the ledger, because a digest of a small argument set can be guessed. The request digest is one of them: it covers the arguments, and a `ledger_create` fact shows every other field it hashes. New facts do not store it. Facts stored before this change keep it in the catalog file, and both readers leave it out of what they return; the file itself is as protected as the ledger beside it. This covers observation output only: the invocation response envelope still carries `arguments_digest` to its own caller.

`custodium.invocation-observation/1` was written only by revision `1d5d880b`. It carried the same summary (without `items`) under the name `steps`. The reader returns such a fact with its original schema id and the summary under `logical_steps`.

**Removed field.** `request_digest` is not part of what a reader returns. Create facts written before revision `c2acfe3c` hold it in their stored bytes, under schema `/1` and `/2` alike; those bytes are not rewritten, and both readers and the command drop the field from every returned fact. New create facts do not store it. The digest covers the arguments, so exporting it would let a reader test a small candidate domain; the ledger keeps it for idempotency. A consumer that required the field in a returned fact must stop requiring it: there is no compatibility output. No JSON schema file for the returned fact exists in this repository; this page is its description.

## Reading

```
custodium observations --catalog <catalog.db> [--since SEQ] [--limit N] [--summary]
```

The command opens the catalog file read-only: no schema statement, no journal-mode change, no write lock. It can run beside a serving process under the same account. `--summary` prints one object of counts; `final_logical_steps` adds the last snapshot of each invocation. A summary covers at most `--limit` facts after `--since`; `truncated` is true when more exist, and such a summary is not a total. The path is taken literally: `%`, `?` and `#` in a file name are part of the name, and a missing file is an error, never created.

### Reader budgets

Both library readers (`read_observations`, `Catalog.observations_since`) and the command work under fixed budgets. They are conservative safety defaults for the local fixture, not measured performance targets and not a production service level.

| Budget | Value | Meaning |
|---|---|---|
| Page | 500 facts | `--limit` ends at 500. A library caller may ask for 501: the page plus one sentinel row. A larger request is refused before the database is opened; nothing is clamped. |
| Input | 8 MiB | Cumulative UTF-8 bytes of the stored facts of one page, counted from their sizes before any fact text is fetched or decoded. One fact over the budget is refused without reading its text. |
| Output | 8 MiB | Cumulative bytes of the projected facts as the command prints them (sorted keys, one line each). Counted independently of the input. |
| Time | 2 seconds | Monotonic, end to end: lock wait, every SQL statement of the page, fetch, projection and sizing. A statement still running at the deadline is interrupted. For `Catalog.observations_since` the lock wait is the wait for a write transaction of the same process; for the read-only file reader it is the wait on a locked file. |

When a budget runs out the read stops with `ObservationReadAborted` (`reason` is `input_bytes`, `output_bytes`, `deadline` or `locked`). Nothing is returned: there is no partial page, and the command prints nothing to standard output, writes `{"error": "OBSERVATION_READ_ABORTED", "reason": ..., "message": ...}` to standard error and exits 2. The reader keeps no cursor, so nothing advances. Ask for a smaller page.

The command learns `truncated` by looking one row past the limit for existence only; that row's text is not fetched and its size is not charged, so an oversized fact does not make the page before it unreadable. Zero keeps its meaning: `--limit 0` returns no facts and reports `truncated` when any exist.

Each page uses one read transaction; its first read fixes the high-water mark H. The returned facts and the `truncated` flag describe that snapshot. Separate calls may see different H values; no snapshot across pages is promised.

The budgets cover one page of one reader. A reconciliation that reads the ledger and the facts in one transaction under one shared budget does not exist yet.

There is no network route for observations. The fixture delivery adds the summary of the delivered release's catalog to its receipt as `invocation_observations`, or `{"readable": false}` when the release has no such command or the catalog cannot be read.

## Transaction failures

The catalog uses one shared connection. WAL is requested when the catalog is opened and the resulting mode is kept in `Catalog.journal_mode`; an in-memory catalog reports `memory`, and a file that cannot change mode keeps its rollback journal.

- A COMMIT that fails with the transaction still open (a busy rollback-journal catalog) is rolled back before the connection is used again. The original error is reported with a note naming the resolution.
- A COMMIT that fails with no transaction left is ambiguous. Nothing is claimed about it; read the durable row again before any action that depends on the outcome.
- If the rollback itself fails, the connection is quarantined: reads and writes answer `UNAVAILABLE`. Recovery is the service lifecycle: the process holding the quarantined connection stops, which closes it, and a new process opens the catalog. Opening a second `Catalog` beside a still-open quarantined connection is not a qualified recovery. No automatic restart is built or measured.
- An error raised inside a transaction is never replaced by a cleanup error.

A failure to record a result after an adapter call leaves the invocation `running` with its pre-dispatch step. A later takeover marks that step `outcome_unknown` and applies the operation's idempotency rule, so a write without idempotency or reconciliation is not sent again.
