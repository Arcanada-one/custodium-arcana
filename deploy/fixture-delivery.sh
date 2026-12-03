#!/usr/bin/env bash
# Activate one built Custodium wheel as the read-only fixture instance on this host, check it, and keep the previous
# release for recovery.
#
#   fixture-delivery.sh deliver <wheel> <revision> [<git-dir>]   install, activate, check; restore previous on failure
#   fixture-delivery.sh status                                   print the served revision and the last receipt
#   fixture-delivery.sh stop                                     stop the instance (releases are kept)
#
# Environment (defaults suit a CI runner account with a lingering systemd user manager):
#   CUSTODIUM_FIXTURE_ROOT  base directory for releases and receipts   (default: $HOME/custodium-fixture)
#   CUSTODIUM_FIXTURE_UNIT  systemd user unit name                     (default: custodium-fixture)
#   CUSTODIUM_FIXTURE_PORT  loopback port                              (default: 8795)
#   CUSTODIUM_FIXTURE_FAULT test only: a revision whose checks are forced to fail (recovery drills)
#
# The instance binds only to 127.0.0.1, registers only the bundled synthetic fixtures in a fresh catalog, has no
# secrets map, and its single synthetic token may read the two fixture projects and nothing else (default deny).
# The token is generated on the host into a 0600 file and is never printed.
set -euo pipefail
umask 077

ROOT=${CUSTODIUM_FIXTURE_ROOT:-$HOME/custodium-fixture}
UNIT=${CUSTODIUM_FIXTURE_UNIT:-custodium-fixture}
PORT=${CUSTODIUM_FIXTURE_PORT:-8795}
HERE=$(cd "$(dirname "$0")" && pwd)
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
UNIT_FILE=$HOME/.config/systemd/user/$UNIT.service
URL=http://127.0.0.1:$PORT

log() { printf '%s\n' "$*" >&2; }
served_revision() { curl -fsS --max-time 3 "$URL/health" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision",""))' 2>/dev/null || true; }
current_rev() { [ -L "$ROOT/current" ] && basename "$(readlink "$ROOT/current")" || true; }

write_unit() {  # <release dir> <revision>
  # Called inside an if/&& list, where set -e is off: every consequential step must return its failure itself.
  mkdir -p "$(dirname "$UNIT_FILE")" || { log "unit directory not writable"; return 1; }
  cat > "$UNIT_FILE" <<EOF || { log "unit file write failed"; return 1; }
[Unit]
Description=Custodium read-only fixture instance

[Service]
Environment=CUSTODIUM_REVISION=$2
WorkingDirectory=$1/data
ExecStart=$1/venv/bin/custodium serve --catalog $1/data/catalog.db --policy $1/config/policy.json --tokens $1/config/tokens.json --fixtures --host 127.0.0.1 --port $PORT
NoNewPrivileges=yes
UMask=0077
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload || { log "daemon-reload failed"; return 1; }
  systemctl --user enable "$UNIT" >/dev/null 2>&1 || { log "enable failed"; return 1; }
  systemctl --user reset-failed "$UNIT" >/dev/null 2>&1 || true
  systemctl --user restart "$UNIT" || { log "restart failed"; return 1; }
}

stop_unit() {  # report stopped only when the unit is inactive and nothing answers on the port
  local st
  systemctl --user disable --now "$UNIT" >/dev/null 2>&1 || log "disable --now returned an error"
  st=$(systemctl --user is-active "$UNIT" 2>/dev/null || true)
  if { [ "$st" = inactive ] || [ "$st" = failed ]; } && [ -z "$(served_revision)" ] \
     && ! curl -fsS --max-time 2 -o /dev/null "$URL/health" 2>/dev/null; then
    log "instance stopped (unit $st, no listener on $PORT)"; return 0
  fi
  log "STOP_UNVERIFIED: unit ${st:-unknown}, served revision on $PORT: $(served_revision | grep . || echo none read)"; return 4
}

activate() {  # <release dir> <revision> <receipt out>; unit switch and checks, one failure path for both
  write_unit "$1" "$2" || return 1
  check "$1" "$2" "$3"
}

check() {  # <release dir> <revision> <receipt out>; exit 0 only when every check holds
  local rel=$1 rev=$2 out=$3 pid
  [ -n "${CUSTODIUM_FIXTURE_FAULT:-}" ] && [ "$CUSTODIUM_FIXTURE_FAULT" = "$rev" ] && { log "injected check fault for $rev"; return 1; }
  for _ in $(seq 1 40); do [ "$(served_revision)" = "$rev" ] && break; sleep 0.5; done
  [ "$(served_revision)" = "$rev" ] || { log "health revision is not $rev"; return 1; }
  pid=$(systemctl --user show -p MainPID --value "$UNIT")
  # the serving process must run from this release's own environment, not only report its revision
  tr '\0' ' ' < "/proc/$pid/cmdline" | grep -qF "$rel/venv/bin/custodium serve" || { log "serving process is not from this release"; return 1; }
  "$rel/venv/bin/python" -I "$HERE/fixture-smoke.py" "$rel/config/token" "$URL" "$rev" "$out"
}

deliver() {
  local wheel=$1 rev=$2 gitdir=${3:-} cur rel
  [[ $rev =~ ^[0-9a-f]{40}$ ]] || { log "revision must be a full commit sha"; exit 2; }
  mkdir -p "$ROOT/releases" "$ROOT/receipts"
  exec 9>"$ROOT/.lock"; flock 9   # one activation at a time on this host
  cur=$(current_rev)
  if [ -n "$cur" ] && [ "$cur" != "$rev" ] && [ -n "$gitdir" ]; then
    # an older run must never replace a newer activation
    if ! git -C "$gitdir" merge-base --is-ancestor "$cur" "$rev"; then
      log "served revision $cur is not an ancestor of $rev; refusing to replace it"; exit 3
    fi
  fi
  rel=$ROOT/releases/$rev
  if [ "$cur" = "$rev" ]; then
    log "revision $rev is already the current release; re-checking it"
  else
    rm -rf "$rel"; mkdir -p "$rel/artifact" "$rel/config" "$rel/data"
    cp "$wheel" "$rel/artifact/"
    (cd "$rel/artifact" && sha256sum -- *.whl > SHA256SUMS)
    python3 -m venv "$rel/venv"
    "$rel/venv/bin/pip" install -q --disable-pip-version-check "$rel/artifact/"*.whl
    "$rel/venv/bin/python" -I - "$rel/config" <<'PY'
import hashlib, json, os, secrets, sys
cfg = sys.argv[1]
tok = secrets.token_urlsafe(32)
with open(os.path.join(cfg, "token"), "w") as f:
    f.write(tok)
json.dump({"tokens": {hashlib.sha256(tok.encode()).hexdigest(): {"actor_id": "reader", "namespace": "fixture", "expires_at": None}}},
          open(os.path.join(cfg, "tokens.json"), "w"))
json.dump({"actors": {"fixture/reader": {"projects": {"demo-work": ["read"], "demo-notes": ["read"]}, "programs": ["*"]}}},
          open(os.path.join(cfg, "policy.json"), "w"))
PY
    chmod 0400 "$rel/config/"*
    "$rel/venv/bin/custodium" register --catalog "$rel/data/catalog.db" --fixtures > "$rel/data/register.json"
  fi
  if activate "$rel" "$rev" "$ROOT/receipts/$rev.json"; then
    [ -n "$cur" ] && [ "$cur" != "$rev" ] && ln -sfn "$ROOT/releases/$cur" "$ROOT/previous"
    ln -sfn "$rel" "$ROOT/current"
    # keep only the current and the previous release
    for d in "$ROOT"/releases/*; do
      case "$(basename "$d")" in "$rev"|"$cur") ;; *) rm -rf "$d" ;; esac
    done
    tree=$( [ -n "$gitdir" ] && git -C "$gitdir" rev-parse "$rev^{tree}" 2>/dev/null || true)
    python3 -I - "$ROOT/receipts/$rev.json" "$rel/artifact/SHA256SUMS" "$tree" <<'PY'
import json, sys
receipt, sums, tree = sys.argv[1:4]
r = json.load(open(receipt))
digest, name = open(sums).read().split()[:2]
r["artifact"] = {"file": name, "sha256": digest}
r["source_tree"] = tree or None
json.dump(r, open(receipt, "w"), indent=1, sort_keys=True)
print(json.dumps(r, indent=1, sort_keys=True))
PY
    log "DELIVERED $rev"
    return 0
  fi
  log "activation of $rev failed"
  if [ -n "$cur" ] && [ "$cur" != "$rev" ] && [ -d "$ROOT/releases/$cur" ]; then
    if activate "$ROOT/releases/$cur" "$cur" "$ROOT/receipts/$cur.restored.json"; then
      log "RESTORED previous release $cur"
    else
      # do not leave a release serving that failed its own checks
      log "previous release $cur did not pass its checks after restore"
      stop_unit || exit 4
    fi
  else
    # nothing verified to fall back to: do not leave an unverified release serving
    log "no previous release"
    stop_unit || exit 4
  fi
  exit 1
}

case "${1:-}" in
  deliver) shift; deliver "$@" ;;
  status)
    echo "unit: $(systemctl --user is-active "$UNIT" 2>/dev/null || true)"
    echo "served revision: $(served_revision)"
    echo "current release: $(current_rev)"
    r=$(current_rev); [ -n "$r" ] && [ -f "$ROOT/receipts/$r.json" ] && cat "$ROOT/receipts/$r.json"
    ;;
  stop) stop_unit ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
