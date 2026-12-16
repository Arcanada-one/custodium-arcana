#!/usr/bin/env bash
# Build the fixture delivery artifact from the canonical working directory at its current main commit and publish it,
# immutable, into the artifact store the delivery workflow reads. Run by the integrator before pushing that commit.
#
#   publish-artifact.sh <store dir> [<reader user>]
#
# The store is created owner-only (0700) with a read-only ACL for the reader account (the CI runner user), so the
# runner can read published artifacts and nothing else of this account. Each commit gets <store>/<commit>/ with:
#   the wheel, fixture-delivery.sh, fixture-smoke.py, manifest.json (commit, tree, sha256 of every file).
# The wheel is built from `git archive` of the commit, never from the working tree, so uncommitted work in the shared
# canonical directory neither blocks a publication nor leaks into it. Refuses when HEAD is not attached to main or any
# packaged file differs from the commit's own blob. A commit that is already published is verified, never rewritten.
set -euo pipefail
umask 077

STORE=${1:?usage: publish-artifact.sh <store dir> [<reader user>]}
READER=${2:-}
REPO=$(git rev-parse --show-toplevel)
cd "$REPO"
log() { printf '%s\n' "$*" >&2; }

[ "$(git symbolic-ref -q --short HEAD || true)" = main ] || { log "HEAD is not attached to main"; exit 2; }
REV=$(git rev-parse HEAD)
TREE=$(git rev-parse "HEAD^{tree}")

if [ ! -e "$STORE" ]; then
  mkdir -m 0700 "$STORE"
  [ -n "$READER" ] && setfacl -m "u:$READER:rX" -m "d:u:$READER:rX" "$STORE"
fi
[ -d "$STORE" ] && [ ! -L "$STORE" ] && [ "$(stat -c %u "$STORE")" = "$(id -u)" ] || { log "store is not a directory owned by $(id -un)"; exit 2; }
case "$(stat -c %A "$STORE")" in ?????w????|????????w?) log "store is group- or other-writable"; exit 2 ;; esac

OUT=$STORE/$REV
if [ -e "$OUT" ]; then
  # already published: verify, never rewrite
  (cd "$OUT" && python3 -I - "$REV" "$TREE" <<'PY'
import hashlib, json, sys
m = json.load(open("manifest.json"))
assert m["commit"] == sys.argv[1] and m["tree"] == sys.argv[2], "manifest names another commit"
for name, digest in m["files"].items():
    assert hashlib.sha256(open(name, "rb").read()).hexdigest() == digest, name
PY
  ) || { log "existing publication for $REV does not verify"; exit 3; }
  log "ALREADY_PUBLISHED $REV"; exit 0
fi

STAGE=$(mktemp -d "$STORE/.stage-$REV.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
SRC=$(mktemp -d)
trap 'rm -rf "$STAGE" "$SRC"' EXIT
git archive --format=tar "$REV" | tar -x -C "$SRC"
python3 -m venv "$STAGE/.build"
"$STAGE/.build/bin/pip" wheel -q --disable-pip-version-check --no-deps -w "$STAGE" "$SRC" >&2
rm -rf "$STAGE/.build" "$SRC"
WHEEL=$(cd "$STAGE" && ls -- *.whl)

# the wheel's package files must be exactly the commit's blobs: same set, same bytes (an in-tree build can pick up
# stale or untracked files)
python3 -I - "$STAGE/$WHEEL" "$REV" <<'PY'
import subprocess, sys, zipfile
wheel, rev = sys.argv[1:3]
z = zipfile.ZipFile(wheel)
packaged = sorted(n for n in z.namelist() if n.startswith("custodium/"))
tracked = subprocess.run(["git", "ls-tree", "-r", "--name-only", rev, "custodium"], check=True,
                         capture_output=True, text=True).stdout.split()
assert packaged == sorted(tracked), f"packaged files differ from the commit: {sorted(set(packaged) ^ set(tracked))}"
for name in packaged:
    blob = subprocess.run(["git", "show", f"{rev}:{name}"], check=True, capture_output=True).stdout
    assert z.read(name) == blob, f"{name} differs from the commit's blob"
lic = [n for n in z.namelist() if n.endswith(".dist-info/licenses/LICENSE")]
assert lic and z.read(lic[0]) == subprocess.run(["git", "show", f"{rev}:LICENSE"], check=True, capture_output=True).stdout
print(f"wheel bound to {rev}: {len(packaged)} package files byte-equal", file=sys.stderr)
PY

# delivery assets come from the commit's blobs, not from the working tree
git show "$REV:deploy/fixture-delivery.sh" > "$STAGE/fixture-delivery.sh"
git show "$REV:deploy/fixture-smoke.py" > "$STAGE/fixture-smoke.py"

python3 -I - "$STAGE" "$REV" "$TREE" "$WHEEL" <<'PY'
import hashlib, json, os, sys
stage, rev, tree, wheel = sys.argv[1:5]
files = {n: hashlib.sha256(open(os.path.join(stage, n), "rb").read()).hexdigest()
         for n in (wheel, "fixture-delivery.sh", "fixture-smoke.py")}
json.dump({"schema": "custodium-fixture-artifact/1", "commit": rev, "tree": tree, "wheel": wheel, "files": files},
          open(os.path.join(stage, "manifest.json"), "w"), indent=1, sort_keys=True)
PY

# the integrator's HEAD must not have moved while building (the tree's uncommitted state is irrelevant: the build
# read only the commit)
[ "$(git rev-parse HEAD)" = "$REV" ] || { log "HEAD moved during the build"; exit 3; }

chmod 0440 "$STAGE"/*
chmod 0550 "$STAGE"
mv -T "$STAGE" "$OUT"   # atomic: readers see the whole publication or none
trap - EXIT
log "PUBLISHED $REV"
cat "$OUT/manifest.json"
