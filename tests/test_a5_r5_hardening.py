"""A5 r5 hardening: strict KEY=VALUE entrypoint loader (DEVIL #13485), Bot-Brain/Gateway-SWE, doc idempotency fix."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from custodium import entrypoint_env
from custodium import policy_admission as pa

ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = ROOT / "deploy" / "entrypoint.sh"
SEED = ROOT / "deploy" / "examples" / "seed"
PROD_POLICY = ROOT / "deploy" / "examples" / "policy" / "prod-policy.json"


def test_entrypoint_env_never_executes_shell_metacharacters(tmp_path):
    pwn = tmp_path / "pwned"
    env_file = tmp_path / "secrets.env"
    env_file.write_text(
        f"# comment line\n\n"
        f"MBX_A=$(touch {pwn})\n"
        f"MBX_B=`touch {pwn}`\n"
        f"MBX_C='quoted_val'\n"
        f"MBX_D=\"double_quoted\"\n",
        encoding="utf-8",
    )
    parsed = entrypoint_env.parse_env_file(env_file)
    assert not pwn.exists()
    assert parsed["MBX_A"] == f"$(touch {pwn})"
    assert parsed["MBX_B"] == f"`touch {pwn}`"
    assert parsed["MBX_C"] == "quoted_val"
    assert parsed["MBX_D"] == "double_quoted"


@pytest.mark.parametrize("bad_line", [
    "export MBX_A=secret\n",
    "bad-key=secret\n",
    "lowercase=secret\n",
    "NO_EQUALS_SIGN\n",
    "MBX_DUP=1\nMBX_DUP=2\n",
])
def test_entrypoint_env_refuses_malformed_lines_without_echoing_secret(tmp_path, bad_line):
    env_file = tmp_path / "bad.env"
    env_file.write_text(bad_line.replace("secret", "TOP_SECRET_CANARY_42"), encoding="utf-8")
    with pytest.raises(entrypoint_env.SecretsEnvError) as ei:
        entrypoint_env.parse_env_file(env_file)
    assert "TOP_SECRET_CANARY_42" not in str(ei.value)


def test_entrypoint_sh_execs_strict_loader_without_shell_eval(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    pwn = tmp_path / "should_not_exist"
    out_file = tmp_path / "seen.txt"
    fake_custodium = bin_dir / "custodium"
    fake_custodium.write_text(
        f"#!/bin/sh\nprintf '%s\n' \"$MBX_CANARY\" > '{out_file}'\n",
        encoding="utf-8",
    )
    fake_custodium.chmod(stat.S_IRWXU)

    ov = tmp_path / "overlay"
    pdir = ov / "policy"
    pdir.mkdir(parents=True)
    (pdir / "prod-policy.json").write_text('{"enforce_capabilities": true, "actors": {}}')
    sha = hashlib.sha256((pdir / "prod-policy.json").read_bytes()).hexdigest()
    (pdir / "POLICY-ADMISSION.json").write_text(json.dumps({
        "sha256": sha,
        "announced_in": "test",
        "acked_by": ["DEVIL-Arcana", "Custodium-Brain"],
    }))
    (ov / "oauth_pairs.json").write_text('{"pairs": []}')
    smap = ov / "secrets-map.json"
    smap.write_text(json.dumps({"mailbox.canary": "MBX_CANARY"}))
    (ov / "seed").mkdir()
    (ov / "seed" / "SEED-MANIFEST.json").write_text((SEED / "SEED-MANIFEST.json").read_text(encoding="utf-8"))
    for p in ov.rglob("*"):
        p.chmod(0o750 if p.is_dir() else 0o640)
    ov.chmod(0o750)
    admitted = tmp_path / "ADMITTED-OVERLAY.json"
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

    # Test-only sitecustomize shim so non-root pytest user simulates root-owned mounted overlay
    shim_dir = tmp_path / "py_shim"
    shim_dir.mkdir()
    (shim_dir / "sitecustomize.py").write_text(
        "import os, types\n"
        "_orig = os.lstat\n"
        "def _lstat(p):\n"
        "    st = _orig(p)\n"
        "    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=0)\n"
        "os.lstat = _lstat\n",
        encoding="utf-8",
    )

    sec = tmp_path / "mailbox.env"
    sec.write_text(f"MBX_CANARY=$(touch {pwn})\n", encoding="utf-8")
    py_dir = str(Path(sys.executable).parent)
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{py_dir}:{os.environ.get('PATH', '')}",
        "PYTHONPATH": f"{shim_dir}:{ROOT}",
        "CUSTODIUM_SEED_DIR": str(SEED),
        "CUSTODIUM_POLICY_DIR": str(pdir),
        "CUSTODIUM_OVERLAY_DIR": str(ov),
        "CUSTODIUM_ADMITTED_OVERLAY": str(admitted),
        "CUSTODIUM_SECRETS_ENV_FILE": str(sec),
    }
    db = tmp_path / "cat.db"
    # R2: without --secrets-map, serve must fail closed
    res_no_map = subprocess.run(
        [str(ENTRYPOINT), "serve", "--catalog", str(db), "--policy", str(pdir / "prod-policy.json")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_no_map.returncode == 1
    assert "--secrets-map is required" in res_no_map.stderr

    # With --secrets-map, serve succeeds and never evaluates shell metacharacters
    res = subprocess.run(
        [str(ENTRYPOINT), "serve", "--catalog", str(db), "--policy", str(pdir / "prod-policy.json"), "--secrets-map", str(smap)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert not pwn.exists()
    assert out_file.read_text(encoding="utf-8").strip() == f"$(touch {pwn})"


def test_a5_r5_policy_and_seed_fix_bot_brain_namespace_add_gateway_swe_and_doc_wording(tmp_path):
    pol_raw = PROD_POLICY.read_bytes()
    pol = json.loads(pol_raw)
    assert "arcanada/Bot-Brain" in pol["actors"]
    assert "knowledge-collective/Bot-Brain" not in pol["actors"]
    assert "arcanada/Gateway-SWE" in pol["actors"]
    assert len(pol["actors"]) == 16

    # Verify policy passes A5 admission with both acks
    adm = tmp_path / "adm.json"
    adm.write_text(json.dumps({
        "sha256": hashlib.sha256(pol_raw).hexdigest(),
        "announced_in": "test",
        "acked_by": ["DEVIL-Arcana", "Custodium-Brain"],
    }))
    sha, _ = pa.verify(PROD_POLICY, adm)
    assert sha == hashlib.sha256(pol_raw).hexdigest()

    card = json.loads((SEED / "projects" / "collective-mailbox.json").read_text(encoding="utf-8"))
    smap = json.loads((ROOT / "deploy" / "examples" / "secrets-map.json").read_text(encoding="utf-8"))
    assert smap["mailbox.gateway-swe"] == "MBX_GATEWAY_SWE"
    for op in card["operations"]:
        callers = op["exec"]["adapter"]["config"]["auth"]["callers"]
        assert "arcanada/Bot-Brain" in callers
        assert "knowledge-collective/Bot-Brain" not in callers
        assert "arcanada/Gateway-SWE" in callers
        assert set(callers) == set(pol["actors"])
        if op["operation_id"] in ("mail.mailbox.send_message", "mail.mailbox.claim_task"):
            assert "X-Idempotency-Key" not in json.dumps(op["doc"])
