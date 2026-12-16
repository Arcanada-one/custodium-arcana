"""M3 Stage A & Pages Stage P1: the deployment seed (deploy/seed), mail.mailbox.whoami, and pages.components.

DEVIL-Arcana item-6 conditions covered here: A1 (the answer must name the mapped agent, otherwise fail closed
with nothing cached), A2 (no shared fallback, no argument/header/secret_ref chooses the credential), A3 (seed is
admission: digests, no restore of a non-active project or archived/invalidated program, idempotent restart,
entrypoint fail-closed wiring).
"""
import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from custodium import seed_admission
from custodium.adapters import HttpReadAdapter
from custodium.bootstrap import fixtures_dir
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy

REPO = Path(__file__).resolve().parents[1]
SEED = REPO / "deploy" / "examples" / "seed"
ENTRYPOINT = REPO / "deploy" / "entrypoint.sh"
SWE = Actor("Arcana-SWE", "arcanada")
BRAIN = Actor("Custodium-Brain", "arcanada")
STRANGER = Actor("Bot-SWE", "arcanada")
LIFECYCLE_OWNER = LifecycleAuthority(
    subject="owner/seed-lifecycle-test",
    scopes=(LIFECYCLE_MANAGE_SCOPE,),
    verified=True,
)

# synthetic mailbox credentials -> the agent name the synthetic mailbox answers with (None omits name)
KEYS = {"key-swe": "arcana-swe", "key-brain": "custodium-brain", "key-nameless": None}
SEEN: list[dict] = []


class Mailbox(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        SEEN.append({"path": self.path, "auth": auth})
        key = auth.removeprefix("Bearer ")
        if self.path != "/api/whoami" or key not in KEYS:
            self.send_response(401)
            self.end_headers()
            return
        payload = {"description": "synthetic", "webhook_url": None,
                   "created_at": "2026-12-14T00:00:00Z", "last_seen": "2026-12-14T00:00:00Z",
                   "webhook_signed": False, "webhook_auth_set": False}
        if KEYS[key] is not None:
            payload["name"] = KEYS[key]
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class PagesTarget(BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN.append({"path": self.path, "auth": self.headers.get("Authorization")})
        if self.path != "/api/v1/components":
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps({
            "components": [
                {"tag": "ar-card", "description": "Card container", "attributes": ["title"]},
            ],
            "userJavaScriptAllowed": False,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def mailbox():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Mailbox)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    SEEN.clear()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def pages_target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), PagesTarget)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    SEEN.clear()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def seed_copy(tmp_path, base_url=None, pages_base_url=None):
    """A copy of the real seed; optionally rewrites project base_url(s) and re-admits their digests."""
    root = tmp_path / "seed"
    shutil.copytree(SEED, root)
    m = json.loads((root / "SEED-MANIFEST.json").read_text())
    changed = False
    for rel, url in (("projects/collective-mailbox.json", base_url),
                     ("projects/pages-arcana.json", pages_base_url)):
        if url:
            p = root / rel
            card = json.loads(p.read_text())
            card["operations"][0]["exec"]["adapter"]["config"]["base_url"] = url
            p.write_text(json.dumps(card))
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            for entry in m["entries"]:
                if entry["path"] == rel:
                    entry["sha256"] = digest
            changed = True
    if changed:
        (root / "SEED-MANIFEST.json").write_text(json.dumps(m))
    return root


class Secrets:
    def __init__(self, values):
        self.values = values

    def resolve(self, ref):
        if ref not in self.values:
            raise KeyError(ref)
        return self.values[ref]


POLICY = {"arcanada/Arcana-SWE": {"projects": {"collective-mailbox": ["read"]}},
          "arcanada/Custodium-Brain": {"projects": {"collective-mailbox": ["read"]}},
          "arcanada/Bot-SWE": {"projects": {"collective-mailbox": ["read"]}}}


def gateway(catalog, secrets, policy=None):
    return Gateway(catalog, FilePolicy(copy.deepcopy(POLICY if policy is None else policy)), Secrets(secrets),
                   {"http": HttpReadAdapter()})


def whoami(gw, catalog, actor, key="k-1"):
    op = catalog.operation("collective-mailbox", "mail.mailbox.whoami")
    req = {"schema_version": "1", "request_id": "r-1", "operation_id": op["operation_id"],
           "operation_version": op["version"], "contract_digest": op["contract_digest"],
           "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": "whoami"},
           "input": {}, "mandate_ref": None, "trace_id": "t-1", "idempotency_key": key}
    return gw.execute(actor, {"capability_request": req})


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


# ---------------------------------------------------------------- the committed seed itself

def test_committed_seed_matches_its_manifest_and_registers(tmp_path):
    cat = Catalog(tmp_path / "c.db")
    out = seed_admission.apply(cat, SEED)
    assert out["status"] == "applied"
    manifest = json.loads((SEED / "SEED-MANIFEST.json").read_text())
    by_path = {e["path"]: e for e in manifest["entries"]}
    assert "8ccd97c511" in by_path["projects/collective-mailbox.json"]["admitted_by"]
    assert "pending" not in by_path["projects/collective-mailbox.json"]["admitted_by"].lower()
    assert "babd2bbd54" in by_path["projects/pages-arcana.json"]["admitted_by"]

    op = cat.operation("collective-mailbox", "mail.mailbox.whoami")
    cfg = op["exec"]["adapter"]["config"]
    assert op["exec"]["risk_class"] == "read" and cfg["base_url"] == "https://collective.arcanada.ai"
    assert cfg["path"] == "/api/whoami" and "secret_ref" not in cfg["auth"]  # personal bindings only (A2)
    assert cfg["auth"]["identity_field"] == "name"
    assert "query" not in cfg  # no argument reaches the request (A2)

    pages_op = cat.operation("pages-arcana", "pages.components")
    pcfg = pages_op["exec"]["adapter"]["config"]
    assert pages_op["exec"]["risk_class"] == "read"
    assert pages_op["exec"]["idempotency"] == "read_only"
    assert pages_op["exec"]["data_class"] == "public"
    assert pcfg["base_url"] == "https://arcanada.page"
    assert pcfg["path"] == "/api/v1/components"
    assert "auth" not in pcfg  # zero-secret public read (PA14 Stage P1)
    assert pages_op["exec"]["input_schema"] == {"type": "object", "additionalProperties": False, "properties": {}}


def test_restart_with_the_same_seed_changes_nothing(tmp_path):
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, SEED)
    rev = cat.catalog_revision()
    again = seed_admission.apply(cat, SEED)
    assert all(e["changed"] is False for e in again["entries"])
    assert cat.catalog_revision() == rev


# ---------------------------------------------------------------- A3: admission

def test_changed_bytes_refuse_the_whole_seed(tmp_path):
    root = seed_copy(tmp_path)
    p = root / "projects" / "collective-mailbox.json"
    p.write_text(p.read_text().replace("arcana-swe", "custodium-brain", 1))
    cat = Catalog(tmp_path / "c.db")
    with pytest.raises(seed_admission.SeedRefused, match="differ from the admitted digest"):
        seed_admission.apply(cat, root)
    assert cat.project("collective-mailbox") is None
    assert cat.project("pages-arcana") is None


def test_an_unlisted_file_refuses_the_whole_seed(tmp_path):
    root = seed_copy(tmp_path)
    (root / "projects" / "extra.json").write_text("{}")
    cat = Catalog(tmp_path / "c.db")
    with pytest.raises(seed_admission.SeedRefused, match="unlisted"):
        seed_admission.apply(cat, root)
    assert cat.project("collective-mailbox") is None
    assert cat.project("pages-arcana") is None


def test_a_missing_manifest_refuses(tmp_path):
    root = seed_copy(tmp_path)
    (root / "SEED-MANIFEST.json").unlink()
    with pytest.raises(seed_admission.SeedRefused, match="missing"):
        seed_admission.apply(Catalog(tmp_path / "c.db"), root)


def test_a_tombstoned_project_is_never_brought_back(tmp_path):
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, SEED)
    cat.tombstone_project("collective-mailbox")
    with pytest.raises(seed_admission.SeedRefused, match="never brings it back"):
        seed_admission.apply(cat, SEED)
    assert cat.project("collective-mailbox")["state"] == "tombstoned"


def _seed_with_program(tmp_path: Path) -> Path:
    root = tmp_path / "prog-seed"
    for sub in ("interfaces", "projects", "programs"):
        (root / sub).mkdir(parents=True)
    fx = fixtures_dir()
    files = [
        ("interfaces/items.list-1.json", fx / "interfaces" / "items.list-1.json"),
        ("projects/pages-arcana.json", SEED / "projects" / "pages-arcana.json"),
        ("programs/items.titles.json", fx / "programs" / "items.titles.json"),
        ("programs/items.titles.js", fx / "programs" / "items.titles.js"),
    ]
    entries = []
    for rel, src in files:
        dst = root / rel
        shutil.copyfile(src, dst)
        entries.append({
            "path": rel,
            "sha256": hashlib.sha256(dst.read_bytes()).hexdigest(),
            "admitted_by": "test-synthetic-review",
        })
    (root / "SEED-MANIFEST.json").write_text(json.dumps({"schema": "custodium.seed/1", "entries": entries}))
    return root


@pytest.mark.parametrize("action,expected_state", [("archive", "archived"), ("invalidate", "invalidated")])
def test_archived_or_invalidated_program_is_never_brought_back(tmp_path, action, expected_state):
    root = _seed_with_program(tmp_path)
    cat = Catalog(tmp_path / "c.db")
    out = seed_admission.apply(cat, root)
    assert out["status"] == "applied"
    prog = cat.program("items.titles", "1")
    assert prog is not None
    cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action=action,
        event_seq=1,
        contract_digest=prog["contract_digest"],
        authority=LIFECYCLE_OWNER,
        reason=f"test {action}",
    )
    assert cat.program("items.titles", "1") is None
    assert cat.program_lifecycle("items.titles", "1")["state"] == expected_state

    # Add a second project to the seed to verify refusal registers nothing at all
    extra_dst = root / "projects" / "collective-mailbox.json"
    shutil.copyfile(SEED / "projects" / "collective-mailbox.json", extra_dst)
    manifest = json.loads((root / "SEED-MANIFEST.json").read_text())
    manifest["entries"].append({
        "path": "projects/collective-mailbox.json",
        "sha256": hashlib.sha256(extra_dst.read_bytes()).hexdigest(),
        "admitted_by": "test-synthetic-review",
    })
    (root / "SEED-MANIFEST.json").write_text(json.dumps(manifest))

    with pytest.raises(seed_admission.SeedRefused, match=f"is {expected_state}.*never brings it back"):
        seed_admission.apply(cat, root)
    assert cat.program("items.titles", "1") is None
    assert cat.program_lifecycle("items.titles", "1")["state"] == expected_state
    assert cat.project("collective-mailbox") is None


def test_cli_exit_codes(tmp_path, capsys):
    assert seed_admission.main(["--catalog", str(tmp_path / "c.db"), str(SEED)]) == 0
    root = seed_copy(tmp_path)
    (root / "projects" / "extra.json").write_text("{}")
    assert seed_admission.main(["--catalog", str(tmp_path / "d.db"), str(root)]) == 3
    assert "refused" in capsys.readouterr().err


# ---------------------------------------------------------------- A1, A2: whoami through the gateway

def test_whoami_returns_the_callers_own_profile(tmp_path, mailbox):
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe", "mailbox.custodium-brain": "key-brain"})
    out = whoami(gw, cat, SWE)
    assert out["state"] == "succeeded" and out["result"]["name"] == "arcana-swe"
    assert whoami(gw, cat, BRAIN, key="k-2")["result"]["name"] == "custodium-brain"
    assert [s["auth"] for s in SEEN] == ["Bearer key-swe", "Bearer key-brain"]
    assert "key-swe" not in json.dumps(out)


@pytest.mark.parametrize("bad_token", ["key-brain", "key-nameless"])
def test_a_swapped_or_nameless_token_fails_closed_with_nothing_cached(tmp_path, mailbox, bad_token):
    # A1: the reference of Arcana-SWE holds Custodium-Brain's or a nameless credential
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": bad_token})
    e = code_of(lambda: whoami(gw, cat, SWE, key=f"swap-{bad_token}"))
    assert e.code == "UPSTREAM_ERROR" and "different identity" in e.message
    assert "custodium-brain" not in json.dumps(e.to_dict())
    inv = cat.ledger_get(e.details["invocation_id"])
    assert inv["state"] == "failed" and inv.get("result") is None
    # Replaying the same idempotency key never releases a cached answer or leaked identity
    replay = whoami(gw, cat, SWE, key=f"swap-{bad_token}")
    assert replay["state"] == "failed" and replay.get("result") is None
    assert "custodium-brain" not in json.dumps(replay)
    # A fresh call under the same swapped token still fails closed (no positive result cached)
    e2 = code_of(lambda: whoami(gw, cat, SWE, key=f"swap-{bad_token}-2"))
    assert e2.code == "UPSTREAM_ERROR" and "different identity" in e2.message


def test_a_caller_without_a_binding_is_denied_before_any_request(tmp_path, mailbox):
    # A2: no shared fallback; Bot-SWE may read the project by policy but has no personal binding
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe", "mailbox.custodium-brain": "key-brain"})
    assert code_of(lambda: whoami(gw, cat, STRANGER)).code == "AUTHZ_DENIED"
    assert SEEN == []


@pytest.mark.parametrize("bad_input", [
    {"agent": "custodium-brain"},
    {"secret_ref": "mailbox.custodium-brain"},
    {"header": "Authorization"},
    {"Authorization": "Bearer key-brain"},
    {"actor": "arcanada/Custodium-Brain"},
])
def test_an_argument_cannot_choose_the_credential(tmp_path, mailbox, bad_input):
    # A2: the input schema admits no property, so no argument, header or secret_ref can choose the credential
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe", "mailbox.custodium-brain": "key-brain"})
    op = cat.operation("collective-mailbox", "mail.mailbox.whoami")
    req = {"schema_version": "1", "request_id": "r-1", "operation_id": op["operation_id"],
           "operation_version": op["version"], "contract_digest": op["contract_digest"],
           "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": "whoami"},
           "input": bad_input, "mandate_ref": None, "trace_id": "t-1"}
    e = code_of(lambda: gw.execute(SWE, {"capability_request": req}))
    assert e.code in ("INVALID_ARGUMENTS", "INVALID_REQUEST")
    assert SEEN == []


def test_http_adapter_selects_credential_only_from_authenticated_actor(tmp_path, mailbox):
    # A2 defense-in-depth: even if invoked directly with override-shaped args, HttpReadAdapter ignores them
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    op = cat.operation("collective-mailbox", "mail.mailbox.whoami")
    adapter = HttpReadAdapter()
    ctx = CallContext(
        actor=SWE,
        invocation_id="inv-1",
        call_key="ck-1",
        secrets=Secrets({"mailbox.arcana-swe": "key-swe", "mailbox.custodium-brain": "key-brain"}),
    )
    out = adapter.invoke(
        op,
        {
            "secret_ref": "mailbox.custodium-brain",
            "Authorization": "Bearer key-brain",
            "header": "X-Other",
            "actor": "arcanada/Custodium-Brain",
        },
        ctx,
    )
    assert out["name"] == "arcana-swe"
    assert SEEN == [{"path": "/api/whoami", "auth": "Bearer key-swe"}]


def test_empty_policy_sees_and_runs_nothing(tmp_path, mailbox):
    # production starts with no grants: the operation is invisible and not executable
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe"}, policy={})
    found = gw.search(SWE, "collective mailbox whoami")
    assert all("collective-mailbox" not in json.dumps(i) for i in found.get("items", []))
    assert code_of(lambda: whoami(gw, cat, SWE)).code == "NOT_FOUND"
    assert SEEN == []


def test_an_unloaded_secret_stops_before_any_request(tmp_path, mailbox):
    # production before B1 closes: the binding exists but no mailbox token is loaded
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {})
    assert code_of(lambda: whoami(gw, cat, SWE)).code == "UNAVAILABLE"
    assert SEEN == []


# ---------------------------------------------------------------- Pages Stage P1 (zero-secret public read)

def pages_components(gw, catalog, actor, inp=None, key="p-1"):
    op = catalog.operation("pages-arcana", "pages.components")
    req = {"schema_version": "1", "request_id": "r-p1", "operation_id": op["operation_id"],
           "operation_version": op["version"], "contract_digest": op["contract_digest"],
           "context": {"project_id": "pages-arcana", "environment": "test", "purpose": "list components"},
           "input": {} if inp is None else inp, "mandate_ref": None, "trace_id": "t-p1", "idempotency_key": key}
    return gw.execute(actor, {"capability_request": req})


def test_pages_components_runs_with_zero_secrets_and_no_auth_header(tmp_path, pages_target):
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, pages_base_url=pages_target))
    policy = {"arcanada/Arcana-SWE": {"projects": {"pages-arcana": ["read"]}}}
    gw = gateway(cat, {}, policy=policy)
    out = pages_components(gw, cat, SWE)
    assert out["state"] == "succeeded"
    assert out["result"]["userJavaScriptAllowed"] is False
    assert out["result"]["components"][0]["tag"] == "ar-card"
    assert SEEN == [{"path": "/api/v1/components", "auth": None}]
    # Closed empty input schema refuses unexpected arguments before any request
    e = code_of(lambda: pages_components(gw, cat, SWE, inp={"extra": "x"}, key="p-2"))
    assert e.code in ("INVALID_ARGUMENTS", "INVALID_REQUEST")
    assert len(SEEN) == 1


def test_pages_components_hidden_under_empty_default_deny_policy(tmp_path, pages_target):
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, pages_base_url=pages_target))
    gw = gateway(cat, {}, policy={})
    found = gw.search(SWE, "pages components")
    assert all("pages-arcana" not in json.dumps(i) for i in found.get("items", []))
    assert code_of(lambda: pages_components(gw, cat, SWE)).code == "NOT_FOUND"
    assert SEEN == []


# ---------------------------------------------------------------- Container entrypoint fail-closed wiring

def admitted_policy_dir(tmp_path, acked=("DEVIL-Arcana", "Custodium-Brain")):
    """A policy directory the A5 admission check accepts (or, with fewer acks, refuses)."""
    import hashlib
    import json
    d = tmp_path / ("policy-" + "-".join(acked or ("none",)))
    d.mkdir()
    (d / "prod-policy.json").write_text('{"enforce_capabilities": true, "actors": {}}')
    sha = hashlib.sha256((d / "prod-policy.json").read_bytes()).hexdigest()
    (d / "POLICY-ADMISSION.json").write_text(json.dumps({"sha256": sha, "announced_in": "test", "acked_by": list(acked)}))
    return d


def _admitted_overlay_env(tmp_path: Path, pdir: Path) -> dict[str, str]:
    """Create a matching ADMITTED-OVERLAY.json and non-root test shim for entrypoint.sh tests."""
    ov = tmp_path / f"ov-{pdir.name}"
    ov.mkdir(exist_ok=True)
    ov_pol = ov / "policy"
    ov_pol.mkdir(exist_ok=True)
    for name in ("prod-policy.json", "POLICY-ADMISSION.json"):
        (ov_pol / name).write_bytes((pdir / name).read_bytes())
    (ov / "oauth_pairs.json").write_text('{"pairs": []}')
    (ov / "secrets-map.json").write_text("{}")
    (ov / "seed").mkdir(exist_ok=True)
    (ov / "seed" / "SEED-MANIFEST.json").write_bytes((SEED / "SEED-MANIFEST.json").read_bytes())
    for p in ov.rglob("*"):
        p.chmod(0o750 if p.is_dir() else 0o640)
    ov.chmod(0o750)
    admitted = tmp_path / f"admitted-{pdir.name}.json"
    admitted.write_text(json.dumps({
        "schema": "custodium.admitted-overlay/1",
        "announced_in": "test",
        "acked_by": ["DEVIL-Arcana", "Custodium-Brain"],
        "files": {
            rel: hashlib.sha256((ov / rel).read_bytes()).hexdigest()
            for rel in (
                "policy/prod-policy.json",
                "policy/POLICY-ADMISSION.json",
                "oauth_pairs.json",
                "secrets-map.json",
                "seed/SEED-MANIFEST.json",
            )
        },
    }))
    shim_dir = tmp_path / "py_shim"
    shim_dir.mkdir(exist_ok=True)
    (shim_dir / "sitecustomize.py").write_text(
        "import os, types\n"
        "_orig = os.lstat\n"
        "def _lstat(p):\n"
        "    st = _orig(p)\n"
        "    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=0)\n"
        "os.lstat = _lstat\n",
        encoding="utf-8",
    )
    return {
        "PYTHONPATH": f"{shim_dir}:{REPO}",
        "CUSTODIUM_OVERLAY_DIR": str(ov),
        "CUSTODIUM_ADMITTED_OVERLAY": str(admitted),
    }


def test_entrypoint_refuses_to_serve_an_unadmitted_policy(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "served.txt"
    fake_custodium = bin_dir / "custodium"
    fake_custodium.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" > '{marker}'\n")
    fake_custodium.chmod(stat.S_IRWXU)
    py_dir = str(Path(sys.executable).parent)
    unacked_dir = admitted_policy_dir(tmp_path, acked=("Custodium-Brain",))
    env = {
        **os.environ,
        **_admitted_overlay_env(tmp_path, unacked_dir),
        "PATH": f"{bin_dir}:{py_dir}:{os.environ.get('PATH', '')}",
        "CUSTODIUM_SEED_DIR": str(SEED),
        "CUSTODIUM_POLICY_DIR": str(unacked_dir),
    }
    db = tmp_path / "c.db"
    unacked = env["CUSTODIUM_POLICY_DIR"] + "/prod-policy.json"
    res = subprocess.run([str(ENTRYPOINT), "serve", "--catalog", str(db), "--policy", unacked], env=env,
                         capture_output=True, text=True, check=False)
    assert res.returncode == 1
    assert "policy admission REFUSED" in res.stderr
    assert not marker.exists()
    assert not db.exists()

    # N-1: an admitted policy directory does not cover a different --policy path, nor a missing one.
    good = admitted_policy_dir(tmp_path)
    other = tmp_path / "other.json"
    other.write_text('{"actors": {"a/b": {"projects": {"x": ["privileged"]}}}}')
    for extra in (["--policy", str(other)], [f"--policy={other}"], []):
        res = subprocess.run([str(ENTRYPOINT), "serve", "--catalog", str(db), *extra],
                             env={**env, **_admitted_overlay_env(tmp_path, good), "CUSTODIUM_POLICY_DIR": str(good)},
                             capture_output=True, text=True, check=False)
        assert res.returncode == 1, extra
        assert "--policy must be" in res.stderr
        assert not marker.exists()


def test_entrypoint_seeds_catalog_and_fails_closed_on_bad_seed(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "served.txt"
    fake_custodium = bin_dir / "custodium"
    fake_custodium.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" > '{marker}'\n")
    fake_custodium.chmod(stat.S_IRWXU)
    # Put the active python interpreter's dir on PATH after fake bin_dir so `python3` finds custodium
    py_dir = str(Path(sys.executable).parent)
    pdir = admitted_policy_dir(tmp_path)
    pol = str(pdir / "prod-policy.json")
    env = {
        **os.environ,
        **_admitted_overlay_env(tmp_path, pdir),
        "PATH": f"{bin_dir}:{py_dir}:{os.environ.get('PATH', '')}",
        "CUSTODIUM_SEED_DIR": str(SEED),
        "CUSTODIUM_POLICY_DIR": str(pdir),
    }

    # 1. Valid seed: entrypoint applies seed and hands off to `custodium serve ...`
    db_ok = tmp_path / "ok.db"
    res = subprocess.run(
        [str(ENTRYPOINT), "serve", "--catalog", str(db_ok), "--policy", pol],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert marker.read_text().strip() == f"serve --catalog {db_ok} --policy {pol}"
    cat = Catalog(db_ok)
    assert cat.operation("collective-mailbox", "mail.mailbox.whoami") is not None
    assert cat.operation("pages-arcana", "pages.components") is not None

    # 2. Tampered seed: entrypoint exits 3 and never invokes `custodium`
    bad_seed = seed_copy(tmp_path)
    (bad_seed / "projects" / "extra.json").write_text("{}")
    marker.unlink()
    db_bad = tmp_path / "bad.db"
    res_bad = subprocess.run(
        [str(ENTRYPOINT), "serve", f"--catalog={db_bad}", f"--policy={pol}"],
        env={**env, "CUSTODIUM_SEED_DIR": str(bad_seed)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad.returncode == 3
    assert "refused" in res_bad.stderr
    assert not marker.exists()
