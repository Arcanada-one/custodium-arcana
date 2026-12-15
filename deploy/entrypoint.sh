#!/bin/sh
set -eu

# Verify and apply the bundled deployment seed before starting the server
# (DEVIL-Arcana item-6, A3). Fails closed: any digest mismatch, unlisted file,
# or non-active project/program refusal exits non-zero and prevents startup.
if [ "${1:-}" = "serve" ]; then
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
fi

exec custodium "$@"
