#!/bin/sh
set -eu

# Verify and apply the bundled deployment seed before starting the server
# (DEVIL-Arcana item-6, A3). Fails closed: any digest mismatch, unlisted file,
# or non-active project/program refusal exits non-zero and prevents startup.
if [ "${1:-}" = "serve" ]; then
    # Condition A5: the committed production policy starts only with its admitted sha256 and both acks,
    # and the server must be pointed at exactly that file (no other --policy may slip past the check).
    policy_dir="${CUSTODIUM_POLICY_DIR:-/srv/app/policy}"
    policy=""
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "--policy" ]; then
            policy="$arg"
        fi
        case "$arg" in
            --policy=*) policy="${arg#--policy=}" ;;
        esac
        prev="$arg"
    done
    if [ "$policy" != "$policy_dir/prod-policy.json" ]; then
        echo "policy admission REFUSED: --policy must be $policy_dir/prod-policy.json" >&2
        exit 1
    fi
    python3 -m custodium.policy_admission "$policy_dir/prod-policy.json" "$policy_dir/POLICY-ADMISSION.json"
    catalog=""
    prev=""
    for arg in "$@"; do
        if [ "$prev" = "--catalog" ]; then
            catalog="$arg"
            break
        fi
        case "$arg" in
            --catalog=*)
                catalog="${arg#--catalog=}"
                break
                ;;
        esac
        prev="$arg"
    done
    if [ -n "$catalog" ]; then
        python3 -m custodium.seed_admission --catalog "$catalog" "${CUSTODIUM_SEED_DIR:-/srv/app/seed}"
    fi
    if [ -n "${CUSTODIUM_SECRETS_ENV_FILE:-}" ]; then
        if [ ! -r "$CUSTODIUM_SECRETS_ENV_FILE" ]; then
            echo "secrets env file not readable: $CUSTODIUM_SECRETS_ENV_FILE" >&2
            exit 1
        fi
        set -a
        # shellcheck disable=SC1090
        . "$CUSTODIUM_SECRETS_ENV_FILE"
        set +a
    fi
fi

exec custodium "$@"
