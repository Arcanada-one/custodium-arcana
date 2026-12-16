"""DEVIL #13865 R1-R4 hardening tests:
- R1: deploy/ADMITTED-OVERLAY.json digest-only manifest + fail-closed startup verification
- R2: entrypoint_env fail-closed without --secrets-map + widened denylist (LD_*, PYTHON*, proxy, TLS, NODE_OPTIONS)
- R3: resolve_overlay_dir / overlay_admission refuse group/world-writable, symlinks, or uid != 0
- R4: deploy/publish-artifact.sh builds from git archive cleanly even with dirty working tree
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from custodium import entrypoint_env, overlay, overlay_admission

ROOT = Path(__file__).resolve().parents[1]
ADMITTED_OVERLAY = ROOT / "deploy" / "ADMITTED-OVERLAY.json"
ENTRYPOINT = ROOT / "deploy" / "entrypoint.sh"
PUBLISH_SCRIPT = ROOT / "deploy" / "publish-artifact.sh"


def _make_overlay_tree(base: Path) -> tuple[Path, Path]:
    ov = base / "overlay"
    (ov / "policy").mkdir(parents=True)
    (ov / "seed").mkdir(parents=True)
    files = {
        "policy/prod-policy.json": b'{"enforce_capabilities": true, "actors": {}}',
        "policy/POLICY-ADMISSION.json": b'{"sha256": "0", "announced_in": "t", "acked_by": ["DEVIL-Arcana", "Custodium-Brain"]}',
        "oauth_pairs.json": b'{"pairs": []}',
        "secrets-map.json": b'{"mailbox.test": "MBX_TEST"}',
        "seed/SEED-MANIFEST.json": b'{"files": {}}',
    }
    digests = {}
    for rel, content in files.items():
        p = ov / rel
        p.write_bytes(content)
        p.chmod(0o640)
        digests[rel] = hashlib.sha256(content).hexdigest()
    for d in (ov, ov / "policy", ov / "seed"):
        d.chmod(0o750)
    manifest = base / "ADMITTED-OVERLAY.json"
    manifest.write_text(
        json.dumps(
            {
                "schema": "custodium.admitted-overlay/1",
                "announced_in": "13564",
                "acked_by": ["DEVIL-Arcana", "Custodium-Brain"],
                "files": digests,
            }
        ),
        encoding="utf-8",
    )
    return ov, manifest


def _fake_lstat_root(real_lstat):
    def _lstat(path):
        st = real_lstat(path)
        return SimpleNamespace(st_mode=st.st_mode, st_uid=0)

    return _lstat


# --- R1: ADMITTED-OVERLAY.json & overlay_admission ---


def test_committed_admitted_overlay_manifest_valid_and_digest_only():
    doc = overlay_admission.verify_manifest(ADMITTED_OVERLAY)
    assert doc["schema"] == "custodium.admitted-overlay/1"
    assert set(overlay_admission.REQUIRED_ACKS) <= set(doc["acked_by"])
    assert set(overlay_admission.REQUIRED_FILES) <= set(doc["files"])
    # CLI --check-manifest must work under isolated python3 -I -B (as in production.yml)
    res = subprocess.run(
        [sys.executable, "-I", "-B", str(ROOT / "custodium" / "overlay_admission.py"), "--check-manifest", str(ADMITTED_OVERLAY)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "overlay admission manifest OK" in res.stdout


def test_overlay_admission_passes_on_matching_digests_and_fails_on_tamper(tmp_path, monkeypatch):
    ov, manifest = _make_overlay_tree(tmp_path)
    monkeypatch.setattr(os, "lstat", _fake_lstat_root(os.lstat))
    verified = overlay_admission.verify_overlay(manifest, ov)
    assert len(verified) == 5

    # Tamper with prod-policy.json -> must refuse fail-closed
    (ov / "policy" / "prod-policy.json").write_bytes(b'{"enforce_capabilities": true, "actors": {"a/b": {}}}')
    with pytest.raises(overlay_admission.OverlayAdmissionRefused, match="does not match admitted"):
        overlay_admission.verify_overlay(manifest, ov)


def test_overlay_admission_refuses_missing_ack_or_missing_required_file(tmp_path):
    _, manifest = _make_overlay_tree(tmp_path)
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    doc["acked_by"] = ["Custodium-Brain"]
    bad = tmp_path / "bad-ack.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(overlay_admission.OverlayAdmissionRefused, match="DEVIL-Arcana"):
        overlay_admission.verify_manifest(bad)

    doc2 = json.loads(manifest.read_text(encoding="utf-8"))
    del doc2["files"]["oauth_pairs.json"]
    bad2 = tmp_path / "bad-files.json"
    bad2.write_text(json.dumps(doc2), encoding="utf-8")
    with pytest.raises(overlay_admission.OverlayAdmissionRefused, match="oauth_pairs.json"):
        overlay_admission.verify_manifest(bad2)


# --- R2: entrypoint_env fail-closed without secrets-map + widened denylist ---


def test_entrypoint_env_refuses_without_secrets_map(tmp_path):
    env_file = tmp_path / "sec.env"
    env_file.write_text("MBX_TEST=abc\n", encoding="utf-8")
    rc = entrypoint_env.main([str(env_file), "--", "true"])
    assert rc == 1


@pytest.mark.parametrize(
    "bad_key",
    [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_SOMETHING_NEW",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUTF8",
        "GCONV_PATH",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "CUSTOM_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "NODE_OPTIONS",
    ],
)
def test_entrypoint_env_denylist_blocks_dangerous_keys(tmp_path, bad_key):
    assert entrypoint_env.is_forbidden_env_key(bad_key)
    env_file = tmp_path / "bad.env"
    env_file.write_text(f"{bad_key}=val\n", encoding="utf-8")
    with pytest.raises(entrypoint_env.SecretsEnvError):
        entrypoint_env.parse_env_file(env_file)

    smap = tmp_path / "secrets-map.json"
    smap.write_text(json.dumps({"ref": bad_key}), encoding="utf-8")
    with pytest.raises(entrypoint_env.SecretsEnvError):
        entrypoint_env.load_allowed_env_keys([smap])


def test_entrypoint_env_refuses_key_outside_secrets_map(tmp_path):
    smap = tmp_path / "secrets-map.json"
    smap.write_text(json.dumps({"mailbox.a": "MBX_A"}), encoding="utf-8")
    allowed = entrypoint_env.load_allowed_env_keys([smap])
    assert allowed == frozenset({"MBX_A"})

    env_file = tmp_path / "sec.env"
    env_file.write_text("MBX_A=ok\nMBX_UNLISTED=nope\n", encoding="utf-8")
    with pytest.raises(entrypoint_env.SecretsEnvError, match="allowlist"):
        entrypoint_env.parse_env_file(env_file, allowed_keys=allowed)


# --- R3: resolve_overlay_dir ownership & write-bit checks ---


def test_resolve_overlay_dir_refuses_non_root_uid(tmp_path, monkeypatch):
    ov, _ = _make_overlay_tree(tmp_path)
    real_lstat = os.lstat

    def _non_root(path):
        st = real_lstat(path)
        return SimpleNamespace(st_mode=st.st_mode, st_uid=1000)

    monkeypatch.setattr(os, "lstat", _non_root)
    with pytest.raises(overlay.OverlayPermissionError, match="uid 0"):
        overlay.resolve_overlay_dir(ov)


def test_resolve_overlay_dir_refuses_group_or_world_writable_dir_or_file(tmp_path, monkeypatch):
    ov, _ = _make_overlay_tree(tmp_path)
    monkeypatch.setattr(os, "lstat", _fake_lstat_root(os.lstat))
    assert overlay.resolve_overlay_dir(ov) == ov

    # Group-writable file
    (ov / "oauth_pairs.json").chmod(0o660)
    with pytest.raises(overlay.OverlayPermissionError, match="group- or world-writable"):
        overlay.resolve_overlay_dir(ov)
    (ov / "oauth_pairs.json").chmod(0o640)

    # World-writable subdirectory
    (ov / "policy").chmod(0o757)
    with pytest.raises(overlay.OverlayPermissionError, match="group- or world-writable"):
        overlay.resolve_overlay_dir(ov)
    (ov / "policy").chmod(0o750)

    # Symlink inside overlay
    (ov / "evil_link").symlink_to(ov / "oauth_pairs.json")
    with pytest.raises(overlay.OverlayPermissionError, match="symlink"):
        overlay.resolve_overlay_dir(ov)


# --- R4: publish-artifact.sh uses git archive & ignores dirty tree ---


def test_publish_artifact_sh_uses_git_archive_and_no_clean_tree_gate():
    text = PUBLISH_SCRIPT.read_text(encoding="utf-8")
    assert "git archive --format=tar" in text
    assert 'working tree is not clean' not in text
    assert 'working tree moved during the build' not in text
