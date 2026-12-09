"""custodium CLI: register contracts (admin), inspect the outbox, and serve the three-tool MCP."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .adapters import FixtureAdapter, HttpReadAdapter
from .adapters_http_projected import HTTP_PROJECTED_ADAPTER_KIND, HttpProjectedReadAdapter
from .adapters_http_text import HTTP_TEXT_ADAPTER_KIND, HttpTextReadAdapter
from .bootstrap import fixtures_dir, load_tree
from .catalog import INT64_MAX, OBSERVATION_PAGE_MAX, Catalog
from .errors import CustodiumError
from .gateway import Gateway
from .ports import EnvSecrets, FilePolicy, TokenFileAuth


def _gateway(args) -> Gateway:
    catalog = Catalog(args.catalog)
    policy = FilePolicy.load(args.policy)
    secrets = EnvSecrets(json.loads(Path(args.secrets_map).read_text()) if args.secrets_map else {})
    adapters: dict[str, object] = {
        "http": HttpReadAdapter(),
        HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter(),
        HTTP_TEXT_ADAPTER_KIND: HttpTextReadAdapter(),
    }
    if args.fixtures:
        adapters["fixture"] = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    if getattr(args, "sql_config", None):
        from .adapters_sql import load_sql_read_adapter_from_config

        adapters["sql_read"] = load_sql_read_adapter_from_config(args.sql_config)
    if getattr(args, "effect_config", None):
        from .adapters_effect import EFFECT_ADAPTER_KIND, ScopedEffectAdapter

        eff_cfg = json.loads(Path(args.effect_config).read_text(encoding="utf-8"))
        adapters[EFFECT_ADAPTER_KIND] = ScopedEffectAdapter(**eff_cfg)
    return Gateway(catalog, policy, secrets, adapters)


def _bounded(most: int):
    """A negative --limit read nothing and then reported an empty catalog as truncated (C219). A value past what
    SQLite holds overflowed the binding (C89). --limit ends at the page cap of the reader budgets (C91)."""
    def parse(text: str) -> int:
        n = int(text)
        if n < 0:
            raise argparse.ArgumentTypeError(f"must be 0 or more: {text}")
        if n > most:
            raise argparse.ArgumentTypeError(f"must be at most {most}: {text}")
        return n
    return parse


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="custodium")
    sub = ap.add_subparsers(dest="cmd", required=True)

    reg = sub.add_parser("register", help="publish interfaces, project cards and programs from a directory tree")
    reg.add_argument("--catalog", required=True)
    reg.add_argument("tree", nargs="?", help="directory with interfaces/, projects/, programs/")
    reg.add_argument("--fixtures", action="store_true", help="register the bundled synthetic fixture projects")

    tomb = sub.add_parser("tombstone", help="remove a project; its operations become unavailable")
    tomb.add_argument("--catalog", required=True)
    tomb.add_argument("project_id")

    imp = sub.add_parser("import-library", help="import one library package revision from a pinned Git commit (explicit)")
    imp.add_argument("--catalog", required=True)
    imp.add_argument("--library", required=True, help="custodium-programs Git repository; bytes come from --commit")
    imp.add_argument("--commit", required=True, help="full 40-hex commit id")
    imp.add_argument("--package", required=True, help="e.g. programs/items/items.titles/revisions/1")
    imp.add_argument("--owner", required=True, help="deployment owner bound to this import")

    ev = sub.add_parser("events", help="print outbox events after a sequence number")
    ev.add_argument("--catalog", required=True)
    ev.add_argument("--since", type=int, default=0)

    ob = sub.add_parser("observations", help="print value-free invocation observations after a sequence number; "
                        "opens the catalog read-only, so it is safe beside a serving process")
    ob.add_argument("--catalog", required=True)
    ob.add_argument("--since", type=_bounded(INT64_MAX), default=0)
    ob.add_argument("--limit", type=_bounded(OBSERVATION_PAGE_MAX), default=OBSERVATION_PAGE_MAX)
    ob.add_argument("--summary", action="store_true", help="one JSON object of counts instead of the facts")

    srv = sub.add_parser("serve", help="serve MCP over streamable HTTP")
    srv.add_argument("--catalog", required=True)
    srv.add_argument("--policy", required=True, help="FilePolicy JSON (default deny)")
    srv.add_argument("--tokens", required=True, help="token digest file for TokenFileAuth")
    srv.add_argument("--secrets-map", help="JSON map of secret_ref to environment variable name")
    srv.add_argument("--sql-config", help="optional JSON config binding read-only sql_read sources and allowlisted queries")
    srv.add_argument("--effect-config", help="optional JSON config binding scoped_effect adapter")
    srv.add_argument("--fixtures", action="store_true", help="bind the synthetic fixture adapter")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8790)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "register":
            cat = Catalog(args.catalog)
            out = []
            if args.fixtures:
                out += load_tree(cat, fixtures_dir())
            if args.tree:
                out += load_tree(cat, args.tree)
            print(json.dumps({"registered": out, "catalog_revision": cat.catalog_revision(),
                              "snapshot_digest": cat.snapshot_digest()}, indent=2))
        elif args.cmd == "tombstone":
            print(json.dumps(Catalog(args.catalog).tombstone_project(args.project_id)))
        elif args.cmd == "import-library":
            from .library_import import import_package

            cat = Catalog(args.catalog)
            out = import_package(cat, args.library, args.commit, args.package, args.owner)
            print(json.dumps({"imported": out, "catalog_revision": cat.catalog_revision(),
                              "snapshot_digest": cat.snapshot_digest()}, indent=2))
        elif args.cmd == "events":
            for e in Catalog(args.catalog).events_since(args.since):
                print(json.dumps(e, sort_keys=True))
        elif args.cmd == "observations":
            from .catalog import ObservationReadAborted, read_observations_page, summarize_observations

            # the reader looks one row past the limit, so a summary that did not see every fact says so (C86)
            try:
                obs, truncated = read_observations_page(args.catalog, args.since, args.limit)
            except ObservationReadAborted as stop:  # a budget ran out: no partial output (C91)
                print(json.dumps(stop.to_dict()), file=sys.stderr)
                return 2
            if args.summary:
                print(json.dumps({**summarize_observations(obs), "since": args.since, "limit": args.limit,
                                  "truncated": truncated}, sort_keys=True))
            else:
                for o in obs:
                    print(json.dumps(o, sort_keys=True))
        elif args.cmd == "serve":
            import uvicorn

            from .server import create_app

            app = create_app(_gateway(args), TokenFileAuth(args.tokens))
            uvicorn.run(app, host=args.host, port=args.port)
    except CustodiumError as exc:
        print(json.dumps(exc.to_dict()), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
