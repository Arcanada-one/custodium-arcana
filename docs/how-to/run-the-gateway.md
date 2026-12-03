# Run the portable gateway

This guide starts Custodium 0.3.2 on one machine with the bundled synthetic fixture projects. It needs Python 3.11 or newer, or Docker. It uses no external service, no language model and no real credential.

## 1. Install

```bash
python3 -m venv .venv
.venv/bin/pip install .            # or: .venv/bin/pip install '.[test]' to run the tests
```

## 2. Register the fixtures

```bash
.venv/bin/custodium register --catalog ./runtime-data/catalog.db --fixtures
```

This publishes two interfaces (`items.list/1`, `items.create/1`), two projects (`demo-work`, `demo-notes`) and two programs (`items.titles`, `items.add`). Running it again changes nothing. `custodium events --catalog ./runtime-data/catalog.db` prints the ordered outbox.

Register your own projects the same way: put `interfaces/*.json`, `projects/*.json` and `programs/*.json` (with the program source next to its manifest) in a directory and run `custodium register --catalog ... <directory>`. Registration is an administrator command, not an agent tool. Use the fixture files under `custodium/fixtures/` as templates.

## 3. Create a development identity and grant

Tokens are never stored; the token file holds their sha256 digests.

```bash
TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
python3 - "$TOKEN" > ./runtime-data/tokens.json <<'PY'
import hashlib, json, sys
print(json.dumps({"tokens": {hashlib.sha256(sys.argv[1].encode()).hexdigest(): {"actor_id": "dev", "namespace": "demo"}}}))
PY
cat > ./runtime-data/policy.json <<'JSON'
{"actors": {"demo/dev": {"projects": {"demo-work": ["read", "write_reversible"], "demo-notes": ["read"]}, "programs": ["*"]}}}
JSON
```

The policy is default-deny. A project an actor cannot see behaves exactly like one that does not exist; a visible project without the needed effect returns `AUTHZ_DENIED`.

## 4. Serve

```bash
.venv/bin/custodium serve --catalog ./runtime-data/catalog.db --policy ./runtime-data/policy.json \
  --tokens ./runtime-data/tokens.json --fixtures --port 8790
curl -s http://127.0.0.1:8790/health
```

With Docker, build the image and mount the same directory:

```bash
docker build -t custodium:0.3.2 .
docker run --rm -p 127.0.0.1:8790:8790 -v "$PWD/runtime-data:/srv/data" custodium:0.3.2 \
  serve --catalog /srv/data/catalog.db --policy /srv/data/policy.json --tokens /srv/data/tokens.json --fixtures --host 0.0.0.0
```

## 5. Connect a client

```bash
claude mcp add --transport http --scope user custodium http://127.0.0.1:8790/mcp --header "Authorization: Bearer $TOKEN"
```

Then ask the agent, for example, to list the titles of open tasks in `demo-work`. The expected path is one `custodium.search` and one `custodium.execute` of `items.titles` with `{"project_id": "demo-work", "state": "open", "limit": 5}`. The same program revision serves `demo-notes` with other arguments.

## 6. Automatic fixture delivery

`.github/workflows/fixture-delivery.yml` runs on every push to `main` on a self-hosted runner. It builds one wheel from that exact commit and hands it to `deploy/fixture-delivery.sh`, which:

- installs the wheel into a release directory named by the commit, with a fresh catalog that holds only the bundled synthetic fixtures, no secrets map, and one synthetic token (generated on the host, never printed) that may read the two fixture projects and nothing else;
- refuses to replace a served revision that is not an ancestor of the new one, so an older run never overwrites a newer activation;
- serves it as a systemd user unit on `127.0.0.1`, then checks through a real MCP client: `/health` reports the commit, the serving process runs from that release, a request without a token gets 401, `tools/list` is exactly the three tools, `custodium.search` finds `items.titles`, `custodium.describe` returns the same contract digest with its input schema, a run with that digest reads one fixture project, a warm `reuse` of the contract reads the other (both must return titles, under distinct invocation ids), and a write is refused with `AUTHZ_DENIED`;
- on success keeps this and the previous release and writes a receipt with the wheel's sha256; when switching the unit or any check fails, restores the previous release and checks it again, or stops the instance when there is none or when the restored release fails its own checks. A stop is reported only when the unit is inactive and nothing answers on the port; otherwise the run ends with `STOP_UNVERIFIED` and exit code 4. The receipt binds the commit's source tree hash next to the wheel digest. `CUSTODIUM_FIXTURE_FAULT=<revision>` forces that revision's checks to fail, for recovery drills only.

Manual dispatch offers `status`, `stop` and a re-run of `deliver` for recovery; it is not a release gate. The instance is a fixture endpoint for integration checks, not a production deployment, and dependencies are resolved at install time, so only the Custodium wheel itself is byte-identified.

## What execute does

- `mode: run` runs a program with typed `arguments`; `mode: reuse` does the same but requires the `expected_contract_digest` you already hold and returns `STALE_CONTRACT` if it changed.
- `capability_request` takes a CapabilityRequest v1 for an operation registered with `direct_call: true`; other operations answer `PROGRAM_REQUIRED`.
- A write whose reply is lost returns `OUTCOME_UNKNOWN` with an `invocation_id`. `mode: resume` retries only operations with `target_key` idempotency (the same provider key is reused) or reconciles `reconcile_only` operations; others stay unknown and are not repeated. `mode: status` and `mode: cancel` take the same id. Cancel never claims a rollback.
- Policy grants are keyed by the namespace-qualified principal `<namespace>/<actor_id>`. The same `actor_id` in another namespace gets no grant and sees no invocation.
- Owning an invocation is not enough to read it. `status`, `resume`, `cancel` and an idempotent replay re-check current rights: the program grant and every project and effect the invocation touched. A project the caller can no longer see makes the invocation look nonexistent (`NOT_FOUND`); a withdrawn effect on a visible project returns `AUTHZ_DENIED`. The stored history is kept.
- Each invocation has a generation. A resume, a stale-running takeover and a cancel take it over with a conditional write against the generation they read. Every later write by the previous holder fails with `INVOCATION_CLAIMED`, and the holder's write before each dispatch is that fence, so a fenced holder never dispatches again. A call already in flight when the fence moved stays `outcome_unknown` and is retried only under the rules above. No database transaction is held across an external call.
- Upgrading from 0.1.0: the catalog gains the `generation` column on first open. Grant keys must be renamed to `<namespace>/<actor_id>`. Invocations recorded by 0.1.0 stay in the ledger but are owned by the bare `actor_id`, so callers no longer see them. Rolling back to 0.1.0 needs the catalog file from before the upgrade, because 0.1.0 cannot insert into the wider table.
- Returned evidence holds digests of arguments and results, never their values or any credential.
- The write that records a dispatched step is the point from which the target may have applied the call. A cancel or takeover after that point cannot stop the call already sent: the cancel stops later steps and reports that call under `effects.possible`. Exclusive or hard cancellation needs semantics enforced by the target, not a local check.
- Every envelope and every error raised after an invocation started carries `effects`: call keys whose write answered (`applied`), whose outcome is unknown (`possible`), and reads or writes the target refused (`none`). A `failed` or `cancelled` invocation is not a zero-effect receipt; an empty `possible` list says nothing about calls outside the record. Errors also carry the `invocation_id`.
- The terminal state follows the steps, not the error: while any step may have applied, the invocation stays `outcome_unknown` and resumable, whatever error ended the attempt.
- A call key keeps the binding it was first dispatched with: project, operation, executable contract digest (adapter and retry semantics) and argument digest. If a resume resolves it to anything else, nothing is dispatched; the call stays unknown with its original evidence.
- A write that answers outside its output schema is `outcome_unknown` (the answer does not show the write was not applied); the raw answer is neither stored nor returned, only its digest and `response_valid: false`. A read with a malformed answer fails with `UPSTREAM_ERROR`.
- A finished result is released only under the caller's rights at that moment. If rights were withdrawn while a call was in flight, the receipt is stored and the call answers `AUTHZ_DENIED` or `NOT_FOUND` without the result.
- Adapters state effect certainty. An adapter raises `OutcomeUnknown` when a call may have reached the target, and a plain `CustodiumError` only when the target did not apply that attempt; any other exception counts as unknown. A refusal covers one attempt only: when a retry under the same call key is refused, the earlier attempt stays `possible` and the invocation stays resumable, until a successful answer or a reconciliation of the original key settles it. A refused read simply fails.
- The bundled fixture adapter keeps its records and idempotency keys in process memory. Its deduplication by call key holds within one gateway process; after a restart it starts again from the bundled datasets. No restart-safe write recovery is claimed for the fixture; that needs a target that stores its keys durably.
- The error code states the invocation, not the last attempt. While any call of the invocation may have applied, an error is `OUTCOME_UNKNOWN` with the `invocation_id`, and the attempt's own error is in `details.attempt_error`. A client that reads only the code must then use `mode: status` or `mode: resume` on that invocation, never start a new one. Other codes do not prove that nothing applied:
  - `INVOCATION_CLAIMED` with an `invocation_id` means another call holds or finished that invocation. It is pending, not terminal: read `mode: status` on the same id and never start a new invocation for the same intent.
  - `AUTHZ_DENIED` and `NOT_FOUND` keep their code and carry no `effects`: the caller stops and learns nothing beyond the invocation it holds. An earlier call of that invocation may still have applied; its status can be read again once permission returns.
  - An error that carries `effects` with an empty `possible` list means no call is in doubt. Calls that did apply are still listed in `effects.applied`.
- Upgrading from 0.3.1: no catalog change. An error that ends an attempt while an earlier call may have applied now returns `OUTCOME_UNKNOWN` with `details.attempt_error` instead of the attempt's code, and denials no longer carry `effects`.
- Upgrading from 0.3.0: no catalog change. A refused retry of an unknown write now leaves the invocation `outcome_unknown` instead of `failed`, and an adapter exception that is not a `CustodiumError` now returns `OUTCOME_UNKNOWN`.
- Upgrading from 0.2.0: no catalog change. Clients see the new `effects` field, `invocation_id` and `effects` in error details, and `OUTCOME_UNKNOWN` instead of `UPSTREAM_ERROR` for a malformed answer to a write. Rolling back to 0.2.0 needs no data step.

## Program confinement

Programs are JavaScript evaluated by QuickJS with no host functions: no network, files, processes, modules, clock or randomness. A program only plans calls through declared interfaces; the gateway resolves each call to a registered operation, checks the caller's grant and validates arguments and results. Each program step runs in a short-lived child process with an empty environment, a memory limit, a CPU limit, a wall-clock deadline enforced by the gateway, and no new files or processes. Output size, call count and step count are bounded too. This is not a full operating-system sandbox: run the gateway under OS confinement (an unprivileged container without extra capabilities) when it executes programs you did not review.
