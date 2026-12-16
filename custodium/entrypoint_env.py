"""Strict non-evaluating KEY=VALUE secrets loader for container entrypoint (DEVIL #13485, #13575 N1, #13865 R2).

Parses UTF-8 ``KEY=VALUE`` lines without invoking a shell, refusing malformed lines,
non-identifier keys, duplicate keys, dangerous OS/loader/runtime/proxy env vars,
and any key outside the required ``secrets-map.json`` allowlist, fail-closed and
never printing secret values.
"""
from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Collection, Sequence
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

# Exact dangerous OS / shell / TLS / Node env vars that a secrets env file MUST NEVER set.
FORBIDDEN_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "ENV",
        "BASH_ENV",
        "IFS",
        "SHELL",
        "HOME",
        "USER",
        "TMPDIR",
        "GCONV_PATH",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_OPTIONS",
    }
)

# Prefix-banned env var families (dynamic linker and Python runtime).
FORBIDDEN_ENV_PREFIXES: tuple[str, ...] = ("LD_", "PYTHON")

# Case-insensitive proxy names (and any *_PROXY suffix).
_FORBIDDEN_PROXY_EXACT: frozenset[str] = frozenset(
    {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
)


class SecretsEnvError(ValueError):
    """Raised when a secrets env file or secrets-map allowlist is unreadable or invalid."""


def is_forbidden_env_key(key: str) -> bool:
    """Return True when *key* is banned by exact name, prefix (LD_*, PYTHON*), or proxy rule."""
    if not isinstance(key, str) or not key:
        return True
    upper = key.upper()
    if key in FORBIDDEN_ENV_KEYS or upper in FORBIDDEN_ENV_KEYS:
        return True
    if any(upper.startswith(prefix) for prefix in FORBIDDEN_ENV_PREFIXES):
        return True
    if upper in _FORBIDDEN_PROXY_EXACT or upper.endswith("_PROXY"):
        return True
    return False


def load_allowed_env_keys(secrets_map_paths: Sequence[str | Path]) -> frozenset[str]:
    """Derive the exact allowed environment variable names from ``secrets-map.json`` files.

    Fails closed if no paths are provided, if any file is unreadable/invalid JSON,
    or if any mapped env var name is invalid or forbidden.
    """
    paths = [Path(p) for p in secrets_map_paths if str(p).strip()]
    if not paths:
        raise SecretsEnvError("at least one --secrets-map file is required (fail-closed)")

    allowed: set[str] = set()
    for p in paths:
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise SecretsEnvError(
                f"secrets-map file not readable: {p} ({exc.__class__.__name__})"
            ) from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise SecretsEnvError(f"secrets-map file is not valid UTF-8 JSON: {p}") from None
        if not isinstance(doc, dict):
            raise SecretsEnvError(f"secrets-map must be a JSON object: {p}")
        for ref, var in doc.items():
            if not isinstance(ref, str) or not ref.strip():
                raise SecretsEnvError(f"secrets-map {p}: secret_ref must be a non-empty string")
            if not isinstance(var, str) or not _KEY_RE.match(var):
                raise SecretsEnvError(
                    f"secrets-map {p}: invalid environment variable name for {ref!r}"
                )
            if is_forbidden_env_key(var):
                raise SecretsEnvError(
                    f"secrets-map {p}: forbidden environment variable name {var!r}"
                )
            allowed.add(var)
    return frozenset(allowed)


def parse_env_file(
    path: str | Path,
    *,
    allowed_keys: Collection[str] | None = None,
) -> dict[str, str]:
    """Read and strictly parse ``KEY=VALUE`` lines from *path* without shell evaluation."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise SecretsEnvError(f"secrets env file not readable: {p} ({exc.__class__.__name__})") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretsEnvError(f"secrets env file is not valid UTF-8: {p}") from None

    allowed_set = frozenset(allowed_keys) if allowed_keys is not None else None
    parsed: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in raw_line:
            raise SecretsEnvError(f"secrets env line {lineno}: missing '=' delimiter")
        key_part, val_part = raw_line.split("=", 1)
        key = key_part.strip()
        if is_forbidden_env_key(key):
            raise SecretsEnvError(f"secrets env line {lineno}: forbidden key name {key}")
        if not _KEY_RE.match(key):
            raise SecretsEnvError(f"secrets env line {lineno}: invalid key name")
        if key in parsed:
            raise SecretsEnvError(f"secrets env line {lineno}: duplicate key {key}")
        if allowed_set is not None and key not in allowed_set:
            raise SecretsEnvError(
                f"secrets env line {lineno}: key {key} is not in secrets-map allowlist"
            )
        val = val_part.rstrip("\r\n")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args:
        print(
            "entrypoint_env REFUSED: expected '--secrets-map <map> <env_file> -- <cmd> [args...]'",
            file=sys.stderr,
        )
        return 1
    sep = args.index("--")
    pre = args[:sep]
    cmd = args[sep + 1:]
    if not cmd:
        print(
            "entrypoint_env REFUSED: expected '--secrets-map <map> <env_file> -- <cmd> [args...]'",
            file=sys.stderr,
        )
        return 1

    secrets_maps: list[str] = []
    positional: list[str] = []
    i = 0
    while i < len(pre):
        tok = pre[i]
        if tok == "--secrets-map":
            if i + 1 >= len(pre):
                print("entrypoint_env REFUSED: --secrets-map requires a path", file=sys.stderr)
                return 1
            secrets_maps.append(pre[i + 1])
            i += 2
        elif tok.startswith("--secrets-map="):
            secrets_maps.append(tok.split("=", 1)[1])
            i += 1
        elif tok.startswith("-"):
            print(f"entrypoint_env REFUSED: unknown option {tok}", file=sys.stderr)
            return 1
        else:
            positional.append(tok)
            i += 1

    if len(positional) != 1:
        print(
            "entrypoint_env REFUSED: expected exactly one <env_file> before '--'",
            file=sys.stderr,
        )
        return 1

    # R2 (DEVIL #13865): fail closed in serve mode when no secrets-map is provided.
    if not secrets_maps:
        print(
            "entrypoint_env REFUSED: --secrets-map is required (fail-closed)",
            file=sys.stderr,
        )
        return 1

    env_file = positional[0]
    try:
        allowed_keys = load_allowed_env_keys(secrets_maps)
        loaded = parse_env_file(env_file, allowed_keys=allowed_keys)
    except SecretsEnvError as exc:
        print(f"entrypoint_env REFUSED: {exc}", file=sys.stderr)
        return 1
    env = dict(os.environ)
    env.update(loaded)
    os.execvpe(cmd[0], cmd, env)
    return 1  # unreachable


if __name__ == "__main__":
    raise SystemExit(main())
