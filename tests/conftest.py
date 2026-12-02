import copy
import json

import pytest

from custodium.adapters import FixtureAdapter, HttpReadAdapter
from custodium.bootstrap import fixtures_dir, load_tree
from custodium.catalog import Catalog
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets

ALICE = Actor("alice", "demo")
BOB = Actor("bob", "demo")

POLICY = {
    "demo/alice": {"projects": {"demo-work": ["read", "write_reversible"], "demo-notes": ["read"], "demo-http": ["read"],
                           "demo-raw": ["write_reversible"]},
              "programs": ["*"]},
    # bob sees demo-work metadata and may read it, but may not write; demo-notes is hidden from him
    "demo/bob": {"projects": {"demo-work": ["read"]}, "programs": ["items.titles", "items.add"]},
}


@pytest.fixture
def catalog(tmp_path):
    c = Catalog(tmp_path / "catalog.db")
    load_tree(c, fixtures_dir())
    return c


@pytest.fixture
def fixture_adapter():
    return FixtureAdapter.from_dir(fixtures_dir() / "datasets")


@pytest.fixture
def gateway(catalog, fixture_adapter):
    return Gateway(catalog, FilePolicy(copy.deepcopy(POLICY)), MemorySecrets({"demo-http-key": "synthetic-secret-value"}),
                   {"fixture": fixture_adapter, "http": HttpReadAdapter()})


def project_card(name):
    return json.loads((fixtures_dir() / "projects" / f"{name}.json").read_text())
