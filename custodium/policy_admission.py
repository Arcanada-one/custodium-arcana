"""Fail-closed admission of the production authorization policy (Condition A5).

The production policy is a file in this repository, ``deploy/policy/prod-policy.json``, baked into the image the
deploy broker builds from the deployed main commit. A sibling ``POLICY-ADMISSION.json`` records its sha256, the
announcement that carried the diff, and who acknowledged it::

    {"sha256": "<64 hex>", "announced_in": "<letter or record id>", "acked_by": ["DEVIL-Arcana", "Custodium-Brain"]}

The server must not start unless the policy bytes match that sha256 and both required reviewers are listed. The
check prints the sha256 and a one-line-per-actor grant summary; it never reads or prints tokens.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .ports import _refuse_duplicate_keys

REQUIRED_ACKS = frozenset({"DEVIL-Arcana", "Custodium-Brain"})
_GRANT_KEYS = frozenset({"projects", "visible", "programs", "capabilities"})
# Mirrors catalog.RISK_ORDER (a test keeps them equal). Kept literal so the CI step can run this file as a plain
# script on the runner without importing the package.
EFFECTS = frozenset({"read", "write_reversible", "write_irreversible", "privileged"})
_HEX = frozenset("0123456789abcdef")
# Invariants no admitted policy may loosen, whatever its acks (DEVIL-Arcana idea, A5 r1 review):
# FilePolicy.load defaults enforce_capabilities to False, which skips grant-side capability checks.
MUST_KEEP = {"enforce_capabilities": True}


def _is_sha256(v: object) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _str_list(v: object) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)


class PolicyRefused(Exception):
    """The policy or its admission record failed a check; the server must not start."""


def _load_json(path: Path, what: str) -> object:
    try:
        return json.loads(path.read_bytes(), object_pairs_hook=_refuse_duplicate_keys)
    except (OSError, ValueError) as exc:
        raise PolicyRefused(f"{what} unreadable: {path}: {exc.__class__.__name__}") from None


def grant_lines(policy: dict) -> list[str]:
    """One sorted, deterministic line per actor: '<actor> projects=<p:eff+eff,...> visible=... programs=...'."""
    lines = []
    for actor in sorted(policy.get("actors", {})):
        g = policy["actors"][actor]
        projects = ",".join(f"{p}:{'+'.join(sorted(effs))}" for p, effs in sorted(g.get("projects", {}).items()))
        parts = [f"projects={projects or '-'}"]
        for key in ("visible", "programs", "capabilities"):
            if g.get(key):
                parts.append(f"{key}={','.join(sorted(g[key]))}")
        lines.append(f"{actor} " + " ".join(parts))
    return lines


def verify(policy_path: str | Path, admission_path: str | Path) -> tuple[str, dict]:
    """Return (sha256, policy) when the policy is admitted; raise PolicyRefused otherwise."""
    policy_path, admission_path = Path(policy_path), Path(admission_path)
    try:
        raw = policy_path.read_bytes()
    except OSError as exc:
        raise PolicyRefused(f"policy unreadable: {policy_path}: {exc.__class__.__name__}") from None
    sha = hashlib.sha256(raw).hexdigest()
    adm = _load_json(admission_path, "admission record")
    if not (isinstance(adm, dict) and set(adm) == {"sha256", "announced_in", "acked_by"}):
        raise PolicyRefused("admission record needs exactly sha256, announced_in and acked_by")
    if not _is_sha256(adm["sha256"]):
        raise PolicyRefused("admission sha256 must be 64 lowercase hex characters")
    if not (isinstance(adm["announced_in"], str) and adm["announced_in"].strip()):
        raise PolicyRefused("admission announced_in is empty")
    acked = adm["acked_by"]
    if not (isinstance(acked, list) and all(isinstance(a, str) for a in acked)):
        raise PolicyRefused("admission acked_by must be a list of role names")
    missing = sorted(REQUIRED_ACKS - set(acked))
    if missing:
        raise PolicyRefused(f"policy not acknowledged by: {', '.join(missing)}")
    if sha != adm["sha256"]:
        raise PolicyRefused(f"policy sha256 {sha} does not match the admitted {adm['sha256']}")
    try:
        policy = json.loads(raw, object_pairs_hook=_refuse_duplicate_keys)
    except ValueError:
        raise PolicyRefused("policy is not valid JSON") from None
    actors = policy.get("actors") if isinstance(policy, dict) else None
    if not (isinstance(policy, dict) and set(policy) <= {"actors", "enforce_capabilities"} and isinstance(actors, dict)):
        raise PolicyRefused("policy needs an 'actors' object and nothing but 'enforce_capabilities' beside it")
    for key, value in MUST_KEEP.items():
        if key not in policy or policy[key] is not value:
            raise PolicyRefused(f"policy must keep {key} = {json.dumps(value)}")
    for actor, grant in actors.items():
        if not isinstance(actor, str) or actor.count("/") != 1 or "*" in actor or not all(actor.split("/")):
            raise PolicyRefused(f"actor key must be an explicit '<namespace>/<actor_id>', not {actor!r}")
        if not (isinstance(grant, dict) and set(grant) <= _GRANT_KEYS):
            raise PolicyRefused(f"grant for {actor} has unknown keys")
        projects = grant.get("projects", {})
        if not isinstance(projects, dict):
            raise PolicyRefused(f"grant for {actor}: projects must be an object")
        for project, effects in projects.items():
            if not (isinstance(project, str) and project.strip()) or "*" in project:
                raise PolicyRefused(f"grant for {actor} names a wildcard or empty project")
            if not (isinstance(effects, list) and effects and all(isinstance(e, str) for e in effects)
                    and set(effects) <= EFFECTS and len(set(effects)) == len(effects)):
                raise PolicyRefused(f"grant for {actor} on {project}: effects must be a non-empty list from {sorted(EFFECTS)}")
        for key in ("visible", "programs", "capabilities"):
            if key in grant:
                if not _str_list(grant[key]):
                    raise PolicyRefused(f"grant for {actor}: {key} must be a list of non-empty strings")
                if any("*" in x for x in grant[key]):
                    raise PolicyRefused(f"grant for {actor} uses a wildcard in {key}")
    return sha, policy


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="custodium.policy_admission")
    ap.add_argument("policy")
    ap.add_argument("admission")
    ap.add_argument("--diff-against", metavar="PREVIOUS_POLICY",
                    help="print the grant lines added (+) and removed (-) relative to this earlier policy file")
    args = ap.parse_args(argv)
    try:
        sha, policy = verify(args.policy, args.admission)
    except PolicyRefused as exc:
        print(f"policy admission REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"policy admitted sha256={sha}")
    for line in grant_lines(policy):
        print(f"grant {line}")
    if args.diff_against:
        prev = _load_json(Path(args.diff_against), "previous policy")
        old = set(grant_lines(prev if isinstance(prev, dict) else {}))
        new = set(grant_lines(policy))
        for line in sorted(old - new):
            print(f"grant-diff - {line}")
        for line in sorted(new - old):
            print(f"grant-diff + {line}")
        if old == new:
            print("grant-diff (no change)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
