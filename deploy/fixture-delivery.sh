#!/usr/bin/env bash
# Activate one built Custodium wheel as the read-only fixture instance on this host, check it, and keep the previous
# release for recovery.
#
#   fixture-delivery.sh deliver <wheel> <revision> <source>   install, activate, check; restore previous on failure
#   fixture-delivery.sh status                                print the served revision and the last receipt
#   fixture-delivery.sh stop                                  stop the instance (releases are kept)
#
# <source> names the trusted record of commit ancestry and trees: github:<owner>/<repo> (GitHub API, needs GH_TOKEN)
# or git:<directory>. While another release is current, an activation proceeds only when the source confirms that the
# current revision is an ancestor of the new one; an unknown answer refuses before anything is switched. The source
# tree hash of the new revision is read from the same source and recorded in the receipt.
#
# The script installs itself and fixture-smoke.py into each release (delivery/), so status, stop and recovery run
# from the served release without a source checkout.
#
# Environment (defaults suit a CI runner account with a lingering systemd user manager):
#   CUSTODIUM_FIXTURE_ROOT  base directory for releases and receipts   (default: $HOME/custodium-fixture)
#   CUSTODIUM_FIXTURE_UNIT  systemd user unit name                     (default: custodium-fixture)
#   CUSTODIUM_FIXTURE_PORT  loopback port                              (default: 8795)
#   CUSTODIUM_FIXTURE_FAULT test only: a revision whose checks are forced to fail (recovery drills)
#   CUSTODIUM_FIXTURE_RECEIPT_FAULT test only: any value makes the final receipt publication fail
#   CUSTODIUM_FIXTURE_POINTER_FAULT test only: "previous" or "current" makes publishing that pointer fail
#   CUSTODIUM_ARTIFACT_STORE optional: the trusted publication store; a fallback whose publication is present there must
#                           match its manifest
#
# Exit codes: 0 delivered; 1 activation failed (fallback restored, or instance stopped); 2 usage; 3 refused before any
# switch; 4 stop could not be verified; 5 activated and checked, but the receipt was not published (retry re-checks);
# 6 a release serves and passed its checks, but the release pointers were not published (re-deliver it to reconcile).
#
# The served revision, not only the current pointer, decides: when the instance serves another revision than the
# pointer names, a delivery of that served revision re-checks it and publishes the pointers (reconciliation); any other
# delivery is refused before anything is switched. A release directory that serves is never reinstalled or pruned.
# A served revision counts only when it is bound to this unit: the unit is active, its main process runs from that
# release and owns the listener. An answer from any other process refuses before anything is changed.
#
# A fallback release is used only when it is qualified: the wheel it retains re-hashes to the digest recorded in its
# own published receipt (written only after its checks passed) and, when its publication is still in the store, in the
# publication manifest. That proves the retained artifact, not the integrity of the installed environment; the restored
# release is checked again after activation. An unqualified fallback is not activated.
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
listener_state() {  # present | absent | unknown, from a TCP socket inspection of the port (any local address)
  local out
  out=$(ss -Hltn "sport = :$PORT" 2>/dev/null) || { echo unknown; return; }
  [ -n "$out" ] && echo present || echo absent
}
listener_pids() {  # pids of processes this account can see listening on the port (none for another account's process)
  ss -Hltnp "sport = :$PORT" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
}
bound_revision() {  # <revision>: succeeds when the unit's main process serves that release and owns the listener
  local pid
  [ "$(systemctl --user is-active "$UNIT" 2>/dev/null)" = active ] || return 1
  pid=$(systemctl --user show -p MainPID --value "$UNIT" 2>/dev/null)
  [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF "$ROOT/releases/$1/venv/bin/custodium serve" || return 1
  listener_pids | grep -qx "$pid"
}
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
  local st ls
  systemctl --user disable --now "$UNIT" >/dev/null 2>&1 || log "disable --now returned an error"
  st=$(systemctl --user is-active "$UNIT" 2>/dev/null || true)
  # a TCP socket inspection, not an HTTP request: a failing or refused HTTP answer does not prove the port is closed,
  # and an inspection that cannot run proves nothing either
  ls=$(listener_state)
  if { [ "$st" = inactive ] || [ "$st" = failed ]; } && [ "$ls" = absent ]; then
    log "instance stopped (unit $st, no TCP listener on port $PORT)"; return 0
  fi
  log "STOP_UNVERIFIED: unit ${st:-unknown}, TCP listener on port $PORT: $ls"; return 4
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
  # the answer must come from the unit's own process: active, running this release's environment and owning the
  # listener. A revision string alone could come from a foreign process that took the port during the switch.
  bound_revision "$rev" || { log "revision $rev is not served by unit $UNIT running that release and owning port $PORT"; return 1; }
  local smoke=$rel/delivery/fixture-smoke.py
  [ -f "$smoke" ] || smoke=$HERE/fixture-smoke.py   # a release installed before delivery/ existed
  "$rel/venv/bin/python" -I "$smoke" "$rel/config/token" "$URL" "$rev" "$out" || return 1
  # the smoke talked to whatever held the port; it counts only if the unit still owned it afterwards
  bound_revision "$rev" || { log "unit $UNIT no longer owns port $PORT after the checks of $rev"; return 1; }
}

source_query() {  # <source> ancestor <old> <new> | tree <rev>; prints the answer, nonzero when unknown
  local src=$1 q=$2
  case "$src" in
    git:*)
      if [ "$q" = ancestor ]; then
        # exit 0 = ancestor, 1 = not an ancestor, anything else (unknown commit, no repository) = unknown
        local rc=0; git -C "${src#git:}" merge-base --is-ancestor "$3" "$4" 2>/dev/null || rc=$?
        case $rc in 0) echo yes ;; 1) echo no ;; *) return 1 ;; esac
      else git -C "${src#git:}" rev-parse --verify -q "$3^{tree}"; fi ;;
    github:*)
      local repo=${src#github:}
      if [ "$q" = ancestor ]; then
        # compare old...new: "ahead" means old is an ancestor of new; anything else is not
        case "$(gh api "repos/$repo/compare/$3...$4" --jq .status 2>/dev/null)" in
          ahead) echo yes ;; behind|diverged|identical) echo no ;; *) return 1 ;;
        esac
      else gh api "repos/$repo/commits/$3" --jq .commit.tree.sha 2>/dev/null | grep -E '^[0-9a-f]{40}$'; fi ;;
    *) return 1 ;;
  esac
}

release_digest() {  # <release dir>: "<sha256> <file>" of the wheel installed in that release, re-hashed now
  [ -f "$1/artifact/SHA256SUMS" ] && (cd "$1/artifact" && sha256sum --check --strict --quiet SHA256SUMS >/dev/null 2>&1) \
    && head -1 "$1/artifact/SHA256SUMS" | awk '{print $1, $2}'
}

set_pointer() {  # <previous|current> <target dir>; atomic rename, explicit failure (called where set -e is off)
  local tmp=$ROOT/.$1.new.$$
  [ -n "${CUSTODIUM_FIXTURE_POINTER_FAULT:-}" ] && [ "$CUSTODIUM_FIXTURE_POINTER_FAULT" = "$1" ] && { log "injected $1 pointer fault"; return 1; }
  rm -f "$tmp" && ln -s "$2" "$tmp" && mv -T -f "$tmp" "$ROOT/$1" || { rm -f "$tmp"; log "$1 pointer not published"; return 1; }
}

fallback_qualified() {  # <revision>: the retained wheel matches the release's own receipt (and its publication, if kept)
  local rel=$ROOT/releases/$1 rc=$ROOT/receipts/$1.json want
  [ -d "$rel" ] && [ -f "$rc" ] || { log "fallback $1: no release or no published receipt"; return 1; }
  want=$(python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r.get("ok") is True and r["revision_expected"]==sys.argv[2]; print(r["artifact"]["sha256"], r["artifact"]["file"])' "$rc" "$1" 2>/dev/null) \
    || { log "fallback $1: receipt is not a passing receipt of this revision"; return 1; }
  [ "$(cd "$rel/artifact" && sha256sum -- "${want#* }" 2>/dev/null | awk '{print $1, $2}')" = "$want" ] \
    || { log "fallback $1: retained wheel does not match its receipt"; return 1; }
  if [ -n "${CUSTODIUM_ARTIFACT_STORE:-}" ] && [ -f "$CUSTODIUM_ARTIFACT_STORE/$1/manifest.json" ]; then
    python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); assert m["commit"]==sys.argv[2] and m["wheel"]==sys.argv[4] and m["files"][m["wheel"]]==sys.argv[3]' \
      "$CUSTODIUM_ARTIFACT_STORE/$1/manifest.json" "$1" "${want%% *}" "${want#* }" 2>/dev/null \
      || { log "fallback $1: retained wheel does not match its publication"; return 1; }
  fi
}

publish_receipt() {  # <smoke receipt> <release dir> <tree> <final receipt>; atomic replace, never in place
  local tmp obs
  tmp=$(mktemp "$(dirname "$4")/.receipt.XXXXXX") || return 1
  # OBS-01: counts of the invocation observations this release's catalog holds after the checks, read read-only by
  # the release's own CLI. A release without that command, or an unreadable catalog, is recorded as not readable;
  # it never fails a delivery.
  obs=$("$2/venv/bin/custodium" observations --catalog "$2/data/catalog.db" --summary 2>/dev/null) || obs='{"readable": false}'
  python3 -I - "$1" "$2/artifact/SHA256SUMS" "$3" "$obs" > "$tmp" <<'PY' || { rm -f "$tmp"; return 1; }
import json, sys
smoke, sums, tree = sys.argv[1:4]
r = json.load(open(smoke))
digest, name = open(sums).read().split()[:2]
r["artifact"] = {"file": name, "sha256": digest}
r["source_tree"] = tree or None
try:
    r["invocation_observations"] = json.loads(sys.argv[4])
except ValueError:
    r["invocation_observations"] = {"readable": False}
print(json.dumps(r, indent=1, sort_keys=True))
PY
  [ -n "${CUSTODIUM_FIXTURE_RECEIPT_FAULT:-}" ] && { log "injected receipt publication fault"; rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$4" || { rm -f "$tmp"; return 1; }
  cat "$4"
}

deliver() {
  local wheel=$1 rev=$2 src=${3:-} cur rel tree verdict prev fb smoke incoming served base reconcile
  [[ $rev =~ ^[0-9a-f]{40}$ ]] || { log "revision must be a full commit sha"; exit 2; }
  [ -n "$src" ] || { log "a trusted source (github:<owner>/<repo> or git:<dir>) is required"; exit 2; }
  mkdir -p "$ROOT/releases" "$ROOT/receipts"
  exec 9>"$ROOT/.lock"; flock 9   # one activation at a time on this host
  tree=$(source_query "$src" tree "$rev") || { log "source tree of $rev is unknown; refusing"; exit 3; }
  cur=$(current_rev)
  # what actually serves decides, not only the pointer: a failed pointer publication can leave them apart
  served=$(served_revision)
  if [ -z "$served" ] && [ "$(listener_state)" != absent ]; then
    log "port $PORT is in use but no served revision could be read; refusing"; exit 3
  fi
  if [ -n "$served" ] && ! bound_revision "$served"; then
    log "port $PORT answers revision $served, but not from unit $UNIT running that release under $ROOT; refusing"; exit 3
  fi
  reconcile=""
  if [ -n "$served" ] && [ "$served" != "$cur" ]; then
    if [ "$served" = "$rev" ] && [ -d "$ROOT/releases/$rev" ]; then
      reconcile=1
      log "RECONCILE: $rev serves while the current pointer names ${cur:-nothing}; re-checking it and publishing the pointers"
    else
      log "served revision $served differs from the current pointer ${cur:-none}; refusing to switch (re-deliver $served to reconcile)"
      exit 3
    fi
  fi
  base=${served:-$cur}
  if [ -n "$base" ] && [ "$base" != "$rev" ]; then
    # an older run must never replace a newer activation; an unknown answer refuses too
    verdict=$(source_query "$src" ancestor "$base" "$rev") || { log "ancestry of $base -> $rev is unknown; refusing"; exit 3; }
    [ "$verdict" = yes ] || { log "served revision $base is not an ancestor of $rev; refusing to replace it"; exit 3; }
  fi
  # the release to fall back to: the current one when it is replaced, else the recorded previous one. When reconciling,
  # the pointer's release is a fallback only if it is an ancestor of the served one (it may be a failed revision).
  prev=$( [ -L "$ROOT/previous" ] && basename "$(readlink "$ROOT/previous")" || true)
  if [ -n "$reconcile" ]; then
    fb=$prev
    if [ -n "$cur" ] && [ "$(source_query "$src" ancestor "$cur" "$rev" || true)" = yes ]; then fb=$cur; fi
  elif [ -n "$cur" ] && [ "$cur" != "$rev" ]; then fb=$cur; else fb=$prev; fi
  if [ -n "$fb" ] && { [ "$fb" = "$rev" ] || ! fallback_qualified "$fb"; }; then
    log "fallback release ${fb} is not qualified; continuing without one"; fb=""
  fi
  rel=$ROOT/releases/$rev
  incoming="$(sha256sum < "$wheel" | cut -d' ' -f1) $(basename "$wheel")"
  if [ "$cur" = "$rev" ] || [ -n "$reconcile" ]; then
    # a re-delivery of the current (or served) revision re-checks it, and only with the very bytes it runs
    [ "$(release_digest "$rel")" = "$incoming" ] \
      || { log "installed artifact of $rev ($(release_digest "$rel" || echo none)) differs from the incoming one ($incoming); refusing"; exit 3; }
    log "revision $rev is already the current release with the same artifact; re-checking it"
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
    mkdir -p "$rel/delivery"
    cp "$HERE/fixture-delivery.sh" "$HERE/fixture-smoke.py" "$rel/delivery/"
    chmod 0500 "$rel/delivery/fixture-delivery.sh"; chmod 0400 "$rel/delivery/fixture-smoke.py"
  fi
  # the smoke receipt of this run goes to its own file; the last published receipt stays intact until replaced
  smoke=$(mktemp "$ROOT/receipts/.smoke-$rev.XXXXXX")
  if activate "$rel" "$rev" "$smoke"; then
    # pointers: the fallback first, then current; each is an atomic rename and a failure is classified, never ignored
    if ! { if [ -n "$fb" ]; then set_pointer previous "$ROOT/releases/$fb"
           elif [ -L "$ROOT/previous" ] && [ "$(basename "$(readlink "$ROOT/previous")")" = "$rev" ]; then rm -f "$ROOT/previous"
           fi && set_pointer current "$rel"; }; then
      log "ACTIVATED_POINTER_UNPUBLISHED: $rev serves and passed its checks (served revision: $(served_revision)), current pointer names $(current_rev || true); nothing pruned, smoke evidence kept at $smoke; re-deliver $rev to reconcile"
      exit 6
    fi
    if ! publish_receipt "$smoke" "$rel" "$tree" "$ROOT/receipts/$rev.json"; then
      # the release is active and passed its checks; only the receipt is missing. Nothing is pruned, the smoke
      # evidence stays, and a retry of the same revision re-checks the same bytes and publishes the receipt.
      log "ACTIVATED_RECEIPT_UNPUBLISHED: $rev serves and passed its checks (served revision: $(served_revision)); smoke evidence kept at $smoke"
      exit 5
    fi
    rm -f "$smoke"
    # keep only the current and the fallback release
    fb=$( [ -L "$ROOT/previous" ] && basename "$(readlink "$ROOT/previous")" || true)
    for d in "$ROOT"/releases/*; do
      case "$(basename "$d")" in "$rev"|"$fb") ;; *) rm -rf "$d" ;; esac
    done
    log "DELIVERED $rev"
    return 0
  fi
  log "activation of $rev failed; check evidence kept at $smoke"
  if [ -n "$fb" ]; then
    smoke=$(mktemp "$ROOT/receipts/.smoke-$fb.XXXXXX")
    if activate "$ROOT/releases/$fb" "$fb" "$smoke"; then
      if ! set_pointer current "$ROOT/releases/$fb" && [ "$(current_rev)" != "$fb" ]; then
        log "RESTORED_POINTER_UNPUBLISHED: $fb serves and passed its checks (served revision: $(served_revision)), current pointer names $(current_rev || true); smoke evidence kept at $smoke; re-deliver $fb to reconcile"
        exit 6
      fi
      if [ "$cur" = "$rev" ]; then rm -f "$ROOT/previous"; fi   # the failed revision is no longer a verified fallback
      if publish_receipt "$smoke" "$ROOT/releases/$fb" "" "$ROOT/receipts/$fb.restored.json" >/dev/null; then
        rm -f "$smoke"
      else
        log "restore receipt not published; smoke evidence kept at $smoke"
      fi
      log "RESTORED release $fb (served revision: $(served_revision))"
    else
      # do not leave a release serving that failed its own checks
      log "fallback release $fb did not pass its checks after restore"
      stop_unit || exit 4
    fi
  else
    # nothing verified to fall back to: do not leave an unverified release serving
    log "no fallback release"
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
