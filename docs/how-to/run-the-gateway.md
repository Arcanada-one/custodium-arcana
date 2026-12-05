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

To import one program revision from the [program library](https://github.com/Arcanada-one/custodium-programs), name the exact commit, the package directory and the deployment owner the import is bound to:

```sh
.venv/bin/custodium import-library --catalog ./runtime-data/catalog.db --library <custodium-programs checkout> \
  --commit <40-hex commit> --package programs/items/items.titles/revisions/1 --owner <owner id>
```

Every byte is read from that commit's own Git objects, not from the working tree, and replacement objects (`refs/replace`) and inherited `GIT_*` variables are ignored. Sizes are checked from the object headers before any body is read: at most 33 entries in the package, each closure file at most 262144 bytes and equal to its declared size, `manifest.json` at most 262144 bytes; every Git read also has a hard output cap and a 30-second limit. The record and both schemas must be strict UTF-8 JSON: a duplicate member name (also after unescaping), `NaN`, `Infinity` or a number too large for a finite float is refused. The command checks the package record against the library package schema, the source closure (each file listed once with its size and SHA-256, no unlisted file, no symbolic link) and the schema policy, then publishes the projected program and its import provenance in one transaction. This slice admits read-only packages whose dependencies are interfaces; an operation or program dependency or any write or message effect is refused. Importing the same package again by the same owner changes nothing. A program revision that already exists from another source, owner or package record is refused and left as it is: publish a new revision instead. Nothing imports a package automatically, and importing does not yet apply the library's lifecycle events.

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

Delivery has two halves, so that nothing is built outside the one canonical working directory.

1. **Publish (integrator, before pushing).** `deploy/publish-artifact.sh <store> <runner user>` runs in the canonical working directory, with HEAD attached to `main` and a clean tree. It builds the wheel and checks that its package files are the commit's own blobs: the same set and the same bytes, plus the license. It then takes `fixture-delivery.sh` and `fixture-smoke.py` from the commit's blobs and writes `manifest.json` (commit, source tree, sha256 of every file). Everything lands in `<store>/<commit>/` with a single atomic rename. The store is owner-only, with a read-only ACL for the runner account. A commit that is already published is verified, never rewritten.
2. **Activate (workflow, on every push to `main`).** `.github/workflows/fixture-delivery.yml` runs on a self-hosted runner with no source checkout and builds nothing. It first checks that the store, the publication and every file are owned by the expected uid and are neither group- nor other-writable. It then checks that the manifest names the pushed commit and the source tree GitHub reports for it, copies the files, and checks every digest on the copies. Only then does it run the verified `fixture-delivery.sh`, which:
   - refuses before switching anything when GitHub cannot confirm that the served revision is an ancestor of the new one, so an older run never overwrites a newer activation and an unknown answer counts as a refusal;
   - installs the wheel into a release directory named by the commit, with a fresh catalog that holds the bundled synthetic fixtures, no secrets map unless a host extension declares one (below), and one synthetic token (generated on the host, never printed) that may read the two fixture projects and nothing else, and installs its own verified delivery files under `delivery/`;
   - serves it as a systemd user unit on `127.0.0.1`, then checks through a real MCP client: `/health` reports the commit, the serving process runs from that release, a request without a token gets 401, `tools/list` is exactly the three tools, `custodium.search` finds `items.titles`, `custodium.describe` returns the same contract digest with its input schema, a run with that digest reads one fixture project, a warm `reuse` of the contract reads the other (both must return titles, under distinct invocation ids), and a write is refused with `AUTHZ_DENIED`;
   - on success, keeps this release and the previous one, and writes a receipt with the wheel's sha256 and the source tree;
   - when switching the unit or any check fails, restores the previous release and checks it again. It stops the instance when there is no previous release, or when the restored release fails its own checks.
   - a re-delivery of the current revision proceeds only when the incoming wheel has the same sha256 as the installed one (otherwise it refuses before switching), re-checks it, and keeps the recorded previous release as its fallback, so a failed re-check restores that release instead of stopping;
   - writes each run's check evidence to its own file and publishes the final receipt by an atomic replace. When the release is active and checked but the receipt cannot be published, the run ends with `ACTIVATED_RECEIPT_UNPUBLISHED` and exit code 5, prunes nothing and keeps the evidence; a retry of the same revision re-checks the same bytes and publishes the receipt.
   - publishes the `previous` and `current` pointers by atomic renames and classifies a failure. When a release serves and passed its checks but a pointer could not be published (after an activation or after a restore), the run ends with `ACTIVATED_POINTER_UNPUBLISHED` or `RESTORED_POINTER_UNPUBLISHED` and exit code 6, prunes nothing and keeps the evidence;
   - decides by the revision that actually serves, not only by the `current` pointer. When they disagree, a delivery of the served revision re-checks the same bytes and publishes the pointers (`RECONCILE`); any other delivery is refused with exit code 3 before anything is switched, so a stale pointer can neither let an older revision replace the served one nor reinstall the directory of a serving release. While the port is in use and no served revision can be read, a delivery is refused too;
   - re-hashes the installed wheel against its recorded sha256 before a same-revision re-check.
   - counts a served revision only when it is bound to the unit: the unit is active, its main process runs from that release under the fixture root and owns the listener. Any other process answering on the port is refused with exit code 3 before a directory, unit or pointer is changed;
   - applies the same binding after every activation and restore, before and after the smoke checks: a release whose reported revision matches but whose unit process does not own the listener is neither DELIVERED nor RESTORED; when the fallback fails the same check, the instance is stopped;
   - uses a fallback release only when it is qualified: its retained wheel re-hashes to the digest in its own passing receipt and, while its publication is still in the artifact store, to the publication manifest. This proves the retained artifact, not the installed environment, which the restore re-checks. An unqualified fallback is not activated: the failed release is stopped, as when there is no fallback. A same-revision re-check restarts the unit; it is not a non-disruptive check.
   - optionally takes a **host extension**: a directory in the runner account (`CUSTODIUM_FIXTURE_EXTENSION`, default `~/.config/custodium-fixture/extension`) with `extension.json` and `tree/{interfaces,projects}/*.json`. It is how a deployment binds the fixture to a real target without putting that target, its principals or its secret references into this repository. A new release copies the directory only when every file in it is owned by the runner account and not writable by anyone else and `extension.json` is well formed; it then registers the tree after the fixtures, issues one more local token per declared actor (read on the declared projects only, no program), writes the declared secrets map and lets the unit read the declared environment file, whose values the script never reads. The declared checks (at most 16) run after the delivery checks have passed, each as its actor through `custodium.execute`, only for the revision being delivered and only while the host directory still hashes to what that release was built with: a restored release never calls its old bindings, and retiring the directory stops the calls without a new release. One time budget (`CUSTODIUM_EXTENSION_BUDGET_S`, default 30 seconds) covers the re-check of the host directory and the run together as one absolute deadline on the monotonic clock (a wall-clock step cannot lengthen it), each part under its own outer kill, which is cleanup time and never time in which a call may start; when less than one whole second is left after the re-check no call is made (`preflight_exhausted`); a check that passes it is `timed_out`, later ones are `not_run`, and the block is marked `partial`. The host directory is read by one bounded reader at admission and at the re-check: at most 128 entries and 4 MiB in all, files opened without following links and without blocking. A directory over a limit is refused at admission (`too large`) and gives `{"ran": false, "reason": "preflight_exhausted"}` at the re-check, as does a re-check that runs out of time; in both cases no call is made to any target and the delivery verdict is unchanged. The outer kill cannot end a process stuck in uninterruptible I/O on a dead filesystem; keep the directory on local disk. The receipt gets a `host_extension` block with the extension's sha256, positions and predicate outcomes only; values read from the target and names stay in an owner-only file beside the receipts. An integer check passes on `integer_min` alone; `stable` is reported beside it and required only when the check declares `"stable": true`, and an unchanged count is not by itself proof that a read consumed nothing. Every run is real traffic to the declared target, so the directory's owner decides how long it stays. A refused extension, a tree that does not register, or a failing extension check is recorded and never changes the delivery verdict, the fallback or the pointers. The format is described at the top of `deploy/fixture-delivery.sh`.

A stop is reported only when the unit is inactive and a TCP socket inspection of the port finds no listener; a listener answering with an HTTP error, or an inspection that cannot run, counts as unverified, and the run ends with `STOP_UNVERIFIED` and exit code 4. `CUSTODIUM_FIXTURE_FAULT=<revision>` forces that revision's checks to fail; it is for recovery drills only. A push without a publication fails without touching the served release; a failed publication is not a delivery.

The store path and owner uid are repository variables, not part of this public tree. Manual dispatch offers `status` and `stop`, run from the served release's own `delivery/` files; it is not a release gate. The instance is a fixture endpoint for integration checks, not a production deployment. Dependencies are resolved at install time, so only the Custodium wheel itself is byte-identified.

## What execute does

- `mode: run` runs a program with typed `arguments`; `mode: reuse` does the same but requires the `expected_contract_digest` you already hold and returns `STALE_CONTRACT` if it changed.
- `capability_request` takes a CapabilityRequest v1 for an operation registered with `direct_call: true`. Current permission is checked first: a visible operation whose effect the caller lacks answers `AUTHZ_DENIED`; a permitted operation without `direct_call` answers `PROGRAM_REQUIRED`.
- `custodium.search` decides permission before the missing-program classification. Each operation item carries `allowed_for_caller`. When only operations match, the discovery status is `method_only` if at least one is permitted (`PROGRAM_REQUIRED` when a permitted one needs a program, plus `AUTHZ_DENIED` when some candidates are denied), and `denied` with `AUTHZ_DENIED` when none is. Hidden and nonexistent objects stay indistinguishable.
- A program is a ready match only through a binding the caller may use now: its `projects` lists the visible projects where every required operation resolves and is permitted for its effect, and `allowed_for_caller` is true when that list is not empty. A program grant with only compatible-but-denied projects is not `program_match`: discovery is `denied` with `AUTHZ_DENIED` (or `AUTHZ_DENIED` is added next to a permitted match). This is discovery readiness only; `custodium.execute` still checks every actual call, so a program whose write path is conditional can still run its permitted path.
- For a text query (not an exact id), permitted candidates rank before denied ones and `limit` applies after that ordering, so a denied top hit never hides permitted reuse. An exact id is returned as it is, never replaced by another target.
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

## Personal credential bindings

An HTTP operation can bind a credential to each caller instead of sharing one: `exec.adapter.config.auth.callers` maps a principal `<namespace>/<actor_id>` to `{"secret_ref", "identity", "epoch"}`, and `identity_field` (default `name`) names the top-level member in which the target reports who it answered as. A declared shared `secret_ref` without `callers` keeps its meaning for service-scoped operations; it is not personal delegation.

An HTTP operation can also fix query members at registration: `exec.adapter.config.fixed_query` maps 1-8 names to non-empty strings of at most 64 characters, sent as written on every request. A `fixed_query` key that is present but null is refused. A name that is also an argument slot in `query` is refused at registration, and names that differ only by case count as the same name, so no caller argument can drop or change a fixed member. Use it where the target changes state unless a flag is present, for example a mailbox read that must stay a peek. Together with `result`, which keeps one top-level member of the answer, it lets an operation return a count or a name and keep nothing else.

- Registration refuses a block with both `callers` and a shared `secret_ref`, a `callers` that is not a non-empty map, a principal without a namespace, unexpected members, an identity outside 1-256 characters, and an epoch that is not a non-negative integer (`INVALID_REQUEST`).
- The gateway resolves only the verified caller's own `secret_ref`. A caller without an entry gets `AUTHZ_DENIED` before any request; there is no shared fallback.
- Before a result is kept or released, the answer must report, as a string of at most 256 characters, exactly the identity bound to that caller. A missing, overlong or different identity is `UPSTREAM_ERROR`; the answer is discarded and neither stored nor returned.
- Each dispatched step keeps a private binding fingerprint over target authority (project, operation, base URL), principal, expected identity and epoch, never the secret reference or value. It is not part of the returned evidence.
- Rotation of the same principal keeps earlier results: a new value behind the same reference, or a renamed reference in a new operation version, with the same identity and epoch.
- A remap is any change of identity, a raised `epoch`, a removed entry (revocation) or another base URL. The binding is part of the executable contract, so it needs a new operation version. Afterwards `status`, `resume` and an idempotent replay of invocations made under the earlier binding answer `AUTHZ_DENIED` and dispatch nothing; the stored receipt is kept. Other callers' unchanged bindings are unaffected.
- The identity check trusts the target's own report of who it answered as. It shows that the credential maps to the expected principal at the target; it is not an independent proof of the target's internal authorization.
- Evidence class: source tests against a synthetic local target with three fixture principals in two namespaces (`tests/test_personal_binding.py`). No real provider, live credential, fixture deployment of a personal binding or independent client has been measured.

Discovery treats effect permission and the presence of the caller's own binding as two separate prerequisites
for a personal operation. A caller the policy allows but who has no entry in `auth.callers` is shown the operation
with `allowed_for_caller: false` (search status `denied`), is not listed among a program's eligible projects, and a
direct call answers `AUTHZ_DENIED`, never `PROGRAM_REQUIRED`. Discovery resolves no credential and makes no upstream
request; dispatch and release check the binding again.

When a shared operation becomes personal, results made before the change carry no binding. They are not relabelled
as personally scoped: their state and result are withheld with `AUTHZ_DENIED`, the stored receipt is kept, and the
same idempotency key does not replay them under the new binding. A different policy for historical service-scope
results is the owner's decision.

Retirement does not reopen a result. When the operation that made a step is no longer published (its project was
tombstoned, or a new card omits it), the current authorization for that result cannot be established: status and
same-key replay answer `AUTHZ_DENIED` (or `NOT_FOUND` when the project is no longer visible), the receipt and key
are kept, and the target is not called again. Releasing historical results needs an explicit governed policy; none
exists yet.

The binding snapshot is read before the durable dispatch fence, so after the fence the gateway reads the published
operation, the caller's effect permission and its binding again. A change in between stops the call before the
request and nothing is sent: a revoke, remap or withdrawn right answers `AUTHZ_DENIED`; any other executable change,
including a reference rename that keeps the binding, answers `STALE_CONTRACT`. A resumed write keeps its earlier
possible effect as `outcome_unknown`. This narrows the window to the request itself; it is not atomic cancellation
of a request already on the wire. Inside a program, an earlier answer is checked by the same per-step rule as
release (operation published, right held, binding fingerprint unchanged, no unbound step of a personal operation).
When it fails, the answer stays a private receipt and the program dispatches no further call, so no later call can
carry it. The earlier steps are checked again after each later call's fence, immediately before its request, so a
change to an earlier step's binding or right during that fence also stops the request. A replayed step's stored
answer is not handed back to the program once its binding is lost. A contract change that leaves the caller's binding and rights as they were, such as a reference rename or
another caller's entry, does not stop a running program.

## Program confinement

The HTTP adapter accepts only a 2xx answer as a result and never follows a redirect, even with an injected client that would: a 1xx or 3xx answer is an upstream error whatever body it carries, so a credential bound to the registered URL is never sent elsewhere.

Programs are JavaScript evaluated by QuickJS with no host functions: no network, files, processes, modules, clock or randomness. A program only plans calls through declared interfaces; the gateway resolves each call to a registered operation, checks the caller's grant and validates arguments and results. Each program step runs in a short-lived child process with an empty environment, a memory limit, a CPU limit, a wall-clock deadline enforced by the gateway, and no new files or processes. Output size, call count and step count are bounded too. This is not a full operating-system sandbox: run the gateway under OS confinement (an unprivileged container without extra capabilities) when it executes programs you did not review.
