#!/bin/sh
set -eu

# Verify and apply the bundled deployment seed and admitted overlay before starting the server
# (DEVIL-Arcana item-6 A3, A5, and #13865 R1/R2/R3). Fails closed: any digest mismatch,
# permission violation, missing secrets-map, unlisted file, or non-active project/program
# refusal exits non-zero and prevents startup.
if [ "${1:-}" = "serve" ]; then
    policy_dir="${CUSTODIUM_POLICY_DIR:-/srv/app/policy}"
    # Derive overlay root from CUSTODIUM_OVERLAY_DIR, or from policy_dir when it ends in /policy.
    overlay_dir="${CUSTODIUM_OVERLAY_DIR:-}"
    if [ -z "$overlay_dir" ]; then
        case "$policy_dir" in
            */policy) overlay_dir="${policy_dir%/policy}" ;;
        esac
    fi
    admitted_overlay="${CUSTODIUM_ADMITTED_OVERLAY:-/srv/app/ADMITTED-OVERLAY.json}"

    # Condition R1 + R3 (DEVIL #13865): verify mounted overlay permissions (root-owned, not
    # group/world-writable) and SHA-256 digests against the image-baked ADMITTED-OVERLAY.json.
    if [ -z "$overlay_dir" ]; then
        echo "overlay admission REFUSED: overlay directory could not be determined" >&2
        exit 1
    fi
    python3 -m custodium.overlay_admission "$admitted_overlay" "$overlay_dir"

    # Condition A5: the production policy starts only with its admitted sha256 and both acks,
    # and the server must be pointed at exactly that file (no other --policy may slip past the check).
    policy=""
    catalog=""
    secrets_map=""
    prev=""
    for arg in "$@"; do
        case "$prev" in
            --policy) policy="$arg" ;;
            --catalog) catalog="$arg" ;;
            --secrets-map) secrets_map="$arg" ;;
        esac
        case "$arg" in
            --policy=*) policy="${arg#--policy=}" ;;
            --catalog=*) catalog="${arg#--catalog=}" ;;
            --secrets-map=*) secrets_map="${arg#--secrets-map=}" ;;
        esac
        prev="$arg"
    done
    if [ "$policy" != "$policy_dir/prod-policy.json" ]; then
        echo "policy admission REFUSED: --policy must be $policy_dir/prod-policy.json" >&2
        exit 1
    fi
    python3 -m custodium.policy_admission "$policy_dir/prod-policy.json" "$policy_dir/POLICY-ADMISSION.json"
    if [ -n "$catalog" ]; then
        python3 -m custodium.seed_admission --catalog "$catalog" "${CUSTODIUM_SEED_DIR:-/srv/app/seed}"
    fi
    if [ -n "${CUSTODIUM_SECRETS_ENV_FILE:-}" ]; then
        if [ ! -r "$CUSTODIUM_SECRETS_ENV_FILE" ]; then
            echo "secrets env file not readable: $CUSTODIUM_SECRETS_ENV_FILE" >&2
            exit 1
        fi
        # Condition R2 (DEVIL #13865): refuse to start in serve mode without --secrets-map.
        if [ -z "$secrets_map" ]; then
            echo "entrypoint_env REFUSED: --secrets-map is required in serve mode (fail-closed)" >&2
            exit 1
        fi
        exec python3 -m custodium.entrypoint_env --secrets-map "$secrets_map" "$CUSTODIUM_SECRETS_ENV_FILE" -- custodium "$@"
    fi
fi

exec custodium "$@"
