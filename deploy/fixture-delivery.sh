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
#   CUSTODIUM_FIXTURE_EXTENSION optional host extension directory      (default: $HOME/.config/custodium-fixture/extension)
#   CUSTODIUM_FIXTURE_FAULT test only: a revision whose checks are forced to fail (recovery drills)
#                           or "preflight-stall": the host extension re-check never returns (budget drills)
#                           or "preflight-slow:<seconds>": the re-check answers after that long (budget drills)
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
# The instance binds only to 127.0.0.1, registers the bundled synthetic fixtures in a fresh catalog, and its synthetic
# reader token may read the two fixture projects and nothing else (default deny). Tokens are generated on the host
# into owner-only files and are never printed.
#
# Host extension (optional, CUSTODIUM_FIXTURE_EXTENSION): a directory of this account holding extension.json and
# tree/{interfaces,projects}/*.json. When it is present, owned by this account, not writable by others and well
# formed, a NEW release copies it, registers its tree after the fixtures, issues one more local token per declared
# actor (read on the declared projects only, no program), writes the declared secrets map and lets the unit read the
# declared environment file. This script never reads a value from that file. Whether a release has the extension is
# fixed when the release is built, so a fallback release starts the way it was built. The extension's declared
# checks (at most 16) run only for the revision being delivered, never for a release that is restored, and only
# while the host directory still passes the same trust checks and hashes to what that release was built with: a
# retired or changed directory stops the calls without a new release. They run after the delivery checks passed,
# under one time budget for the whole run (CUSTODIUM_EXTENSION_BUDGET_S, default 30 s, enforced inside the run and
# by an outer kill), and are reported in their own receipt block: positions and predicate outcomes only. Values
# read from the target and names stay in an owner-only file next to the receipts. The block says when it is partial
# (budget spent) or did not run and why; it never decides activation or recovery. Each run is real traffic to the
# declared target; the directory's owner decides how long it stays.
# A refused or unregistrable extension is dropped whole and recorded; it never fails a delivery.
#
#   extension.json: {"schema": "custodium-fixture-extension/1", "environment_file": "/abs/path" | null,
#                    "secrets_map": {"<secret ref>": "<ENV_NAME>"},
#                    "actors": {"<actor id>": {"projects": {"<project id>": ["read"]}}},
#                    "checks": [{"actor": "...", "project_id": "...", "operation_id": "...", "repeat": 1,
#                                "expect": {"equals": <value>} | {"integer_min": 0, "stable": false}}]}
set -euo pipefail
umask 077

ROOT=${CUSTODIUM_FIXTURE_ROOT:-$HOME/custodium-fixture}
UNIT=${CUSTODIUM_FIXTURE_UNIT:-custodium-fixture}
PORT=${CUSTODIUM_FIXTURE_PORT:-8795}
HERE=$(cd "$(dirname "$0")" && pwd)
EXT=${CUSTODIUM_FIXTURE_EXTENSION:-$HOME/.config/custodium-fixture/extension}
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
  local mapflag="" envline="" envf
  if [ -f "$1/config/secrets-map.json" ] && [ -f "$1/config/extension/extension.json" ]; then
    mapflag=" --secrets-map $1/config/secrets-map.json"
    envf=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("environment_file") or "")' "$1/config/extension/extension.json" 2>/dev/null || true)
    # "-": a missing file does not stop the unit; the extension's operations then answer UNAVAILABLE
    [ -n "$envf" ] && envline="EnvironmentFile=-$envf"
  fi
  mkdir -p "$(dirname "$UNIT_FILE")" || { log "unit directory not writable"; return 1; }
  cat > "$UNIT_FILE" <<EOF || { log "unit file write failed"; return 1; }
[Unit]
Description=Custodium read-only fixture instance

[Service]
Environment=CUSTODIUM_REVISION=$2
$envline
WorkingDirectory=$1/data
ExecStart=$1/venv/bin/custodium serve --catalog $1/data/catalog.db --policy $1/config/policy.json --tokens $1/config/tokens.json$mapflag --fixtures --host 127.0.0.1 --port $PORT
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

# One bounded reader of the host extension directory, used at admission and again before a probe, so the digest and
# the limits cannot drift apart. At most 128 entries and 4 MiB in all; a directory is listed entry by entry and left
# at the first entry over the limit; a file is opened without following links and without blocking, checked again
# through the open descriptor, and read in chunks up to what is left of the byte limit.
EXT_TREE_PY=$(cat <<'PY'
import hashlib, os, stat
EXT_MAX_ENTRIES, EXT_MAX_BYTES = 128, 4 * 1024 * 1024
class TreeRefused(Exception):
    """args[0] is one of: 'ownership or mode', 'too large'."""
def _trusted(st, want_file=False):
    kind_ok = stat.S_ISREG(st.st_mode) if want_file else (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode))
    if not kind_ok or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise TreeRefused("ownership or mode")
def tree_files(ext):
    """Sorted relative paths of the regular files under ext; every entry owned by the caller and not writable by others."""
    _trusted(os.lstat(ext))
    rel, seen, total, stack = [], 0, 0, [ext]
    while stack:
        base = stack.pop()
        with os.scandir(base) as it:
            for e in it:
                seen += 1
                if seen > EXT_MAX_ENTRIES:
                    raise TreeRefused("too large")
                st = e.stat(follow_symlinks=False)
                _trusted(st)
                if stat.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                else:
                    total += st.st_size
                    if total > EXT_MAX_BYTES:
                        raise TreeRefused("too large")
                    rel.append(os.path.relpath(e.path, ext))
    return sorted(rel)
def tree_digest(ext, rel, sink=None):
    """sha256 over (relative path, NUL, sha256 of the bytes) in sorted order; sink(path, bytes) sees what was hashed."""
    h, left = hashlib.sha256(), EXT_MAX_BYTES
    for r in rel:
        fd = os.open(os.path.join(ext, r), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            _trusted(os.fstat(fd), want_file=True)
            chunks = []
            while True:
                block = os.read(fd, 65536)
                if not block:
                    break
                left -= len(block)
                if left < 0:
                    raise TreeRefused("too large")
                chunks.append(block)
        finally:
            os.close(fd)
        data = b"".join(chunks)
        h.update(r.encode() + b"\0" + hashlib.sha256(data).digest())
        if sink:
            sink(r, data)
    return h.hexdigest()
PY
)

extension_current() {  # <release dir> <seconds>; 0 current, 1 not current, 3 over a size limit, 124/137 out of time
  # trusted now and equal to what the release was built with. Runs under its own kill: its time is taken from the
  # probe's budget by the caller, and it makes no call to any target.
  timeout -k 2 "$2" python3 -I - "$EXT" "$1/config/extension.state" "$EXT_TREE_PY" "${CUSTODIUM_FIXTURE_FAULT:-}" <<'PY'
import json, sys, time
ext, state, tree_py, fault = sys.argv[1:5]
exec(tree_py)
if fault == "preflight-stall":   # drill only: a preflight that never returns
    time.sleep(3600)
if fault.startswith("preflight-slow:"):   # drill only: a preflight that takes this many seconds and then answers
    time.sleep(float(fault.split(":", 1)[1]))
try:
    want = json.load(open(state)).get("sha256")
    rel = tree_files(ext)
    sys.exit(0 if rel and want and tree_digest(ext, rel) == want else 1)
except TreeRefused as exc:
    sys.exit(3 if exc.args[0] == "too large" else 1)
except Exception:  # noqa: BLE001 - anything unreadable means "not current"
    sys.exit(1)
PY
}

activate() {  # <release dir> <revision> <receipt out> [probe]; unit switch and checks, one failure path for both
  write_unit "$1" "$2" || return 1
  check "$1" "$2" "$3" "${4:-}"
}

check() {  # <release dir> <revision> <receipt out> [probe]; exit 0 only when every check holds
  local rel=$1 rev=$2 out=$3 probe=${4:-} pid budget why deadline left rc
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
  # host extension checks: after the verdict above, in their own files, and never part of it
  rm -f "$out.ext"
  if [ -f "$rel/config/extension/extension.json" ] && grep -q -- '--extension' "$smoke" 2>/dev/null; then
    why=""
    # One budget for the preflight and the probe together, kept as ONE absolute deadline on the monotonic clock
    # (CLOCK_MONOTONIC, the same clock for every process of this boot). The wall clock is not used: it can step
    # backwards and hand time back, and whole seconds undercharge a preflight that ends inside one.
    budget=${CUSTODIUM_EXTENSION_BUDGET_S:-30}
    case "$budget" in ''|*[!0-9]*) budget=30 ;; esac
    [ "$budget" -ge 1 ] && [ "$budget" -le 120 ] || budget=30
    if [ "$probe" != probe ]; then why=restore        # a restored release never calls its old bindings
    else
      deadline=$(python3 -I -c 'import sys, time; print(repr(time.monotonic() + int(sys.argv[1])))' "$budget") || deadline=""
      rc=0
      extension_current "$rel" "$budget" || rc=$?
      # whole seconds left, rounded down; under one second there is no room for a call, so none is made
      left=$(python3 -I -c 'import sys, time; print(max(0, int(float(sys.argv[1]) - time.monotonic())))' "$deadline" 2>/dev/null) || left=0
      case "$left" in ''|*[!0-9]*) left=0 ;; esac
      case "$rc" in
        0) [ "$left" -ge 1 ] || why=preflight_exhausted ;;
        1) why=not_current ;;                # retired or changed on the host since the build
        *) why=preflight_exhausted ;;        # over a size limit, out of time or killed: no call to any target
      esac
    fi
    if [ -z "$why" ]; then
      # The run gets the deadline itself and starts no call after it. The outer kill is cleanup grace for a run that
      # ignores the deadline; it is not time in which a call may start.
      if ! CUSTODIUM_EXTENSION_BUDGET_S=$budget CUSTODIUM_EXTENSION_DEADLINE_MONO=$deadline timeout -k 5 $((left + 15)) \
           "$rel/venv/bin/python" -I "$smoke" --extension "$rel/config" "$URL" "$out.ext" "$ROOT/receipts/$rev.extension.json"; then
        why=killed_or_failed
        log "host extension checks did not finish; the delivery verdict is not affected"
      fi
    fi
    [ -z "$why" ] || printf '{"ran": false, "reason": "%s"}\n' "$why" > "$out.ext"
  fi
  return 0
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
  python3 -I - "$1" "$2/artifact/SHA256SUMS" "$3" "$obs" "$2/config/extension.state" > "$tmp" <<'PY' || { rm -f "$tmp"; return 1; }
import json, sys
smoke, sums, tree = sys.argv[1:4]
r = json.load(open(smoke))
# the host extension block: what the release was built with, and its own checks when they ran. Not part of "ok".
try:
    ext = json.load(open(sys.argv[5]))
except (OSError, ValueError):
    ext = {"present": False, "admitted": False}
if ext.get("admitted"):
    try:
        ext["checks"] = json.load(open(smoke + ".ext"))
    except (OSError, ValueError):
        ext["checks"] = {"ran": False}
r["host_extension"] = ext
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
    "$rel/venv/bin/python" -I - "$rel/config" "$EXT" "$EXT_TREE_PY" <<'PY'
import hashlib, json, os, re, secrets, shutil, stat, sys
cfg, ext = sys.argv[1:3]
exec(sys.argv[3])
tokens, actors = {}, {"fixture/reader": {"projects": {"demo-work": ["read"], "demo-notes": ["read"]}, "programs": ["*"]}}
def issue(actor, file):
    tok = secrets.token_urlsafe(32)
    with open(os.path.join(cfg, file), "w") as f:
        f.write(tok)
    tokens[hashlib.sha256(tok.encode()).hexdigest()] = {"actor_id": actor, "namespace": "fixture", "expires_at": None}
issue("reader", "token")

class Refused(Exception):
    """A fixed reason. Only these texts reach the log; any other failure is reported by its type."""

def admit(ext):
    """Copy a trusted, well-formed host extension into the release; return its digest. Raises Refused."""
    try:
        rel = tree_files(ext)
    except TreeRefused as exc:
        raise Refused(exc.args[0]) from None
    if "extension.json" not in rel or not all(r == "extension.json" or re.fullmatch(r"tree/(interfaces|projects)/[A-Za-z0-9_.-]+\.json", r) for r in rel):
        raise Refused("unexpected files")
    data = {}
    try:   # one bounded read of every file; what is validated and copied below is exactly what was hashed
        digest = tree_digest(ext, rel, data.__setitem__)
    except TreeRefused as exc:
        raise Refused(exc.args[0]) from None
    doc = json.loads(data["extension.json"])
    ident = re.compile(r"[a-z][a-z0-9-]{0,62}")
    extra, smap, env = doc.get("actors") or {}, doc.get("secrets_map") or {}, doc.get("environment_file")
    ok = (doc.get("schema") == "custodium-fixture-extension/1" and isinstance(extra, dict) and isinstance(smap, dict)
          and all(ident.fullmatch(a) and a != "reader" and isinstance(g, dict) and set(g) == {"projects"}
                  and isinstance(g["projects"], dict) and g["projects"]
                  and all(ident.fullmatch(p) and p not in ("demo-work", "demo-notes") and v == ["read"] for p, v in g["projects"].items())
                  for a, g in extra.items())
          and all(isinstance(k, str) and 0 < len(k) <= 128 and isinstance(v, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", v)
                  for k, v in smap.items())
          and (env is None or (isinstance(env, str) and re.fullmatch(r"/[A-Za-z0-9_./-]{1,200}", env) and ".." not in env))
          and isinstance(doc.get("checks") or [], list) and len(doc.get("checks") or []) <= 16
          and all(isinstance(c, dict) and c.get("actor") in extra and ident.fullmatch(str(c.get("project_id")))
                  and isinstance(c.get("operation_id"), str) for c in doc.get("checks") or []))
    if not ok:
        raise Refused("extension.json shape")
    for r in rel:
        dst = os.path.join(cfg, "extension", r)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "wb") as f:
            f.write(data[r])
    # the release as it is without the extension, kept until the tree has registered
    json.dump({"tokens": dict(tokens)}, open(os.path.join(cfg, "tokens.base.json"), "w"))
    json.dump({"actors": dict(actors)}, open(os.path.join(cfg, "policy.base.json"), "w"))
    for a, g in sorted(extra.items()):   # one local token per declared actor: read on its own projects, no program
        issue(a, "token." + a)
        actors["fixture/" + a] = {"projects": g["projects"], "programs": []}
    json.dump(smap, open(os.path.join(cfg, "secrets-map.json"), "w"))
    return digest, len(extra), len(doc.get("checks") or [])

state = {"present": os.path.isdir(ext), "admitted": False}
if state["present"]:
    try:
        digest, n_actors, n_checks = admit(ext)
        state.update(admitted=True, sha256=digest, actors=n_actors, declared_checks=n_checks)
    except Exception as exc:  # noqa: BLE001 - an extension never fails a delivery
        shutil.rmtree(os.path.join(cfg, "extension"), ignore_errors=True)
        for stale in [n for n in os.listdir(cfg) if n.startswith("token.") or n in ("secrets-map.json", "tokens.base.json", "policy.base.json")]:
            os.unlink(os.path.join(cfg, stale))
        tokens = {h: t for h, t in tokens.items() if t["actor_id"] == "reader"}
        actors = {"fixture/reader": actors["fixture/reader"]}
        state["refused"] = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print("host extension refused: " + state["refused"], file=sys.stderr)
json.dump(state, open(os.path.join(cfg, "extension.state"), "w"))
json.dump({"tokens": tokens}, open(os.path.join(cfg, "tokens.json"), "w"))
json.dump({"actors": actors}, open(os.path.join(cfg, "policy.json"), "w"))
PY
    "$rel/venv/bin/custodium" register --catalog "$rel/data/catalog.db" --fixtures > "$rel/data/register.json"
    if [ -d "$rel/config/extension/tree" ]; then
      if "$rel/venv/bin/custodium" register --catalog "$rel/data/catalog.db" "$rel/config/extension/tree" > "$rel/data/register-extension.json" 2>/dev/null; then
        log "host extension: admitted and registered"
        rm -f "$rel/config/tokens.base.json" "$rel/config/policy.base.json"
      else
        # a tree that does not register is dropped whole: its actors, tokens, secrets map, environment file and
        # checks go, and the catalog is built again from the fixtures alone, since a part of the tree may have landed
        log "host extension: its tree did not register; the release is built without it"
        mv -f "$rel/config/tokens.base.json" "$rel/config/tokens.json"
        mv -f "$rel/config/policy.base.json" "$rel/config/policy.json"
        rm -rf "$rel/config/extension" "$rel/config/secrets-map.json" "$rel/config"/token.* "$rel/data/register-extension.json"
        rm -f "$rel/data/catalog.db" "$rel/data/catalog.db-wal" "$rel/data/catalog.db-shm"
        "$rel/venv/bin/custodium" register --catalog "$rel/data/catalog.db" --fixtures > "$rel/data/register.json"
        echo '{"present": true, "admitted": false, "refused": "registration"}' > "$rel/config/extension.state"
      fi
    fi
    find "$rel/config" -type f -exec chmod 0400 {} +
    mkdir -p "$rel/delivery"
    cp "$HERE/fixture-delivery.sh" "$HERE/fixture-smoke.py" "$rel/delivery/"
    chmod 0500 "$rel/delivery/fixture-delivery.sh"; chmod 0400 "$rel/delivery/fixture-smoke.py"
  fi
  # the smoke receipt of this run goes to its own file; the last published receipt stays intact until replaced
  smoke=$(mktemp "$ROOT/receipts/.smoke-$rev.XXXXXX")
  if activate "$rel" "$rev" "$smoke" probe; then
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
    rm -f "$smoke" "$smoke.ext"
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
        rm -f "$smoke" "$smoke.ext"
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
