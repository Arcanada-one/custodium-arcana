# Run the portable gateway

This guide starts Custodium 0.1.0 on one machine with the bundled synthetic fixture projects. It needs Python 3.11 or newer, or Docker. It uses no external service, no language model and no real credential.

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
{"actors": {"dev": {"projects": {"demo-work": ["read", "write_reversible"], "demo-notes": ["read"]}, "programs": ["*"]}}}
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
docker build -t custodium:0.1.0 .
docker run --rm -p 127.0.0.1:8790:8790 -v "$PWD/runtime-data:/srv/data" custodium:0.1.0 \
  serve --catalog /srv/data/catalog.db --policy /srv/data/policy.json --tokens /srv/data/tokens.json --fixtures --host 0.0.0.0
```

## 5. Connect a client

```bash
claude mcp add --transport http --scope user custodium http://127.0.0.1:8790/mcp --header "Authorization: Bearer $TOKEN"
```

Then ask the agent, for example, to list the titles of open tasks in `demo-work`. The expected path is one `custodium.search` and one `custodium.execute` of `items.titles` with `{"project_id": "demo-work", "state": "open", "limit": 5}`. The same program revision serves `demo-notes` with other arguments.

## What execute does

- `mode: run` runs a program with typed `arguments`; `mode: reuse` does the same but requires the `expected_contract_digest` you already hold and returns `STALE_CONTRACT` if it changed.
- `capability_request` takes a CapabilityRequest v1 for an operation registered with `direct_call: true`; other operations answer `PROGRAM_REQUIRED`.
- A write whose reply is lost returns `OUTCOME_UNKNOWN` with an `invocation_id`. `mode: resume` retries only operations with `target_key` idempotency (the same provider key is reused) or reconciles `reconcile_only` operations; others stay unknown and are not repeated. `mode: status` and `mode: cancel` take the same id. Cancel never claims a rollback.
- Returned evidence holds digests of arguments and results, never their values or any credential.

## Program confinement

Programs are JavaScript evaluated by QuickJS with no host functions: no network, files, processes, modules, clock or randomness. A program only plans calls through declared interfaces; the gateway resolves each call to a registered operation, checks the caller's grant and validates arguments and results. Each program step runs in a short-lived child process with an empty environment, a memory limit, a CPU limit, a wall-clock deadline enforced by the gateway, and no new files or processes. Output size, call count and step count are bounded too. This is not a full operating-system sandbox: run the gateway under OS confinement (an unprivileged container without extra capabilities) when it executes programs you did not review.
