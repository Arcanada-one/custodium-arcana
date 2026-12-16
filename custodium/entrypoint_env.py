"""Strict non-evaluating KEY=VALUE secrets loader for container entrypoint (DEVIL #13485).

Parses UTF-8 ``KEY=VALUE`` lines without invoking a shell, refusing malformed lines,
non-identifier keys, or duplicate keys fail-closed and never printing secret values.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


class SecretsEnvError(ValueError):
    """Raised when a secrets env file is unreadable or contains invalid syntax."""


def parse_env_file(path: str | Path) -> dict[str, str]:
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

    parsed: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in raw_line:
            raise SecretsEnvError(f"secrets env line {lineno}: missing '=' delimiter")
        key_part, val_part = raw_line.split("=", 1)
        key = key_part.strip()
        if not _KEY_RE.match(key):
            raise SecretsEnvError(f"secrets env line {lineno}: invalid key name")
        if key in parsed:
            raise SecretsEnvError(f"secrets env line {lineno}: duplicate key {key}")
        val = val_part.rstrip("\r\n")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" not in args:
        print("entrypoint_env REFUSED: expected '<env_file> -- <cmd> [args...]'", file=sys.stderr)
        return 1
    sep = args.index("--")
    if sep != 1 or sep + 1 >= len(args):
        print("entrypoint_env REFUSED: expected '<env_file> -- <cmd> [args...]'", file=sys.stderr)
        return 1
    env_file = args[0]
    cmd = args[sep + 1:]
    try:
        loaded = parse_env_file(env_file)
    except SecretsEnvError as exc:
        print(f"entrypoint_env REFUSED: {exc}", file=sys.stderr)
        return 1
    env = dict(os.environ)
    env.update(loaded)
    os.execvpe(cmd[0], cmd, env)
    return 1  # unreachable


if __name__ == "__main__":
    raise SystemExit(main())
