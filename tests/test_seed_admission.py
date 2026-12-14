"""M3 Stage A: the deployment seed (deploy/seed) and its mail.mailbox.whoami operation.

DEVIL-Arcana item-6 conditions covered here: A1 (the answer must name the mapped agent, otherwise fail closed),
A2 (no shared fallback, no argument chooses the credential), A3 (seed is admission: digests, no restore of a
non-active project, idempotent restart).
"""
import copy
import hashlib
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from custodium import seed_admission
from custodium.adapters import HttpReadAdapter
from custodium.catalog import Catalog
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy

SEED = Path(__file__).resolve().parents[1] / "deploy" / "seed"
SWE = Actor("Arcana-SWE", "arcanada")
BRAIN = Actor("Custodium-Brain", "arcanada")
STRANGER = Actor("Bot-SWE", "arcanada")

# synthetic mailbox credentials -> the agent name the synthetic mailbox answers with
KEYS = {"key-swe": "arcana-swe", "key-brain": "custodium-brain"}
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
        body = json.dumps({"name": KEYS[key], "description": "synthetic", "webhook_url": None,
                           "created_at": "2026-12-14T00:00:00Z", "last_seen": "2026-12-14T00:00:00Z",
                           "webhook_signed": False, "webhook_auth_set": False}).encode()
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


def seed_copy(tmp_path, base_url=None):
    """A copy of the real seed; with base_url, its card points at the synthetic mailbox and the digest is re-admitted."""
    root = tmp_path / "seed"
    shutil.copytree(SEED, root)
    if base_url:
        p = root / "projects" / "collective-mailbox.json"
        card = json.loads(p.read_text())
        card["operations"][0]["exec"]["adapter"]["config"]["base_url"] = base_url
        p.write_text(json.dumps(card))
        m = json.loads((root / "SEED-MANIFEST.json").read_text())
        m["entries"][0]["sha256"] = hashlib.sha256(p.read_bytes()).hexdigest()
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
    op = cat.operation("collective-mailbox", "mail.mailbox.whoami")
    cfg = op["exec"]["adapter"]["config"]
    assert op["exec"]["risk_class"] == "read" and cfg["base_url"] == "https://collective.arcanada.ai"
    assert cfg["path"] == "/api/whoami" and "secret_ref" not in cfg["auth"]  # personal bindings only (A2)
    assert cfg["auth"]["identity_field"] == "name"
    assert "query" not in cfg  # no argument reaches the request (A2)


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


def test_an_unlisted_file_refuses_the_whole_seed(tmp_path):
    root = seed_copy(tmp_path)
    (root / "projects" / "extra.json").write_text("{}")
    cat = Catalog(tmp_path / "c.db")
    with pytest.raises(seed_admission.SeedRefused, match="unlisted"):
        seed_admission.apply(cat, root)
    assert cat.project("collective-mailbox") is None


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


def test_a_swapped_token_fails_closed(tmp_path, mailbox):
    # A1: the reference of Arcana-SWE holds Custodium-Brain's credential (operator error)
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-brain"})
    e = code_of(lambda: whoami(gw, cat, SWE))
    assert e.code == "UPSTREAM_ERROR" and "different identity" in e.message
    assert "custodium-brain" not in json.dumps(e.to_dict())
    inv = cat.ledger_get(e.details["invocation_id"])
    assert inv["state"] == "failed" and inv.get("result") is None


def test_a_caller_without_a_binding_is_denied_before_any_request(tmp_path, mailbox):
    # A2: no shared fallback; Bot-SWE may read the project by policy but has no personal binding
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe", "mailbox.custodium-brain": "key-brain"})
    assert code_of(lambda: whoami(gw, cat, STRANGER)).code == "AUTHZ_DENIED"
    assert SEEN == []


def test_an_argument_cannot_choose_the_credential(tmp_path, mailbox):
    # A2: the input schema admits no property, so no argument can name an agent, a secret or a path
    cat = Catalog(tmp_path / "c.db")
    seed_admission.apply(cat, seed_copy(tmp_path, mailbox))
    gw = gateway(cat, {"mailbox.arcana-swe": "key-swe"})
    op = cat.operation("collective-mailbox", "mail.mailbox.whoami")
    req = {"schema_version": "1", "request_id": "r-1", "operation_id": op["operation_id"],
           "operation_version": op["version"], "contract_digest": op["contract_digest"],
           "context": {"project_id": "collective-mailbox", "environment": "test", "purpose": "whoami"},
           "input": {"agent": "custodium-brain"}, "mandate_ref": None, "trace_id": "t-1"}
    e = code_of(lambda: gw.execute(SWE, {"capability_request": req}))
    assert e.code in ("INVALID_ARGUMENTS", "INVALID_REQUEST")
    assert SEEN == []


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
