# Deployment Examples (Synthetic)

This directory contains **generic, synthetic** configuration examples for
Custodium Arcana (`oauth_pairs.json`, `secrets-map.json`, `policy/`, and
`seed/`). They are used for documentation and unit/integration tests only.

Production tenant overlays MUST NOT be committed to this public repository.
In production, mount a private host overlay directory (for example
`/etc/custodium-prod/overlay` owned by `root:999`, mode `0750`/`0640`)
read-only at `/config/overlay` and point `CUSTODIUM_POLICY_DIR`,
`CUSTODIUM_SEED_DIR`, `--policy`, `--oauth-pairs`, and `--secrets-map` at it
(see `docker-compose.prod.yml`).
