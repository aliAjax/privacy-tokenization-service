# 034 Privacy Tokenization Service

Pure Go reference service for tenant-scoped sensitive-data tokenization. It implements random, deterministic, HMAC and digit format-preserving token derivation, AES-256-GCM vault mappings, Luhn preservation, a `KeyProvider` boundary, key rotation with old-version reads, token revocation, incident freezing, streaming batch workers and purpose-bound two-person detokenization.

The built-in memory KMS and repository are development-only. Plaintext is never included in logs, audit metadata, metrics, token responses or errors. Production deployments must replace both ports with audited HSM/KMS and durable encrypted storage.

## Run

```sh
make test
make run
```

The server listens on `:8080`. Seeded resources are `ns_demo`, `policy_card`, profile `card`, and key `kms-demo`. Use purpose `support`; input must be a 16-digit card number.

## Authorization workflow

1. `POST /api/v1/tokenize` returns an opaque `tok_*` reference.
2. `POST /api/v1/detokenization-requests` creates a five-minute, single-use request.
3. A distinct approver calls `POST .../{id}/approve`.
4. A distinct resolving actor calls `POST .../{id}/resolve`; replay is rejected.
5. `POST /api/v1/tokens/{id}/revoke` permanently blocks resolution.

Key rotation uses `POST /api/v1/keys/kms-demo/rotate`. New writes use the current version while old ciphertext remains readable by its recorded version. Incident freeze is represented in the service layer and blocks token creation.

## Architecture

`cmd/server` assembles ports. `domain` owns entities and invariants; `crypto` owns AES-GCM/HMAC/Luhn utilities; `policy` owns purpose and rate decisions; `service` coordinates use cases; `repository` defines storage ports; `batch` streams chunks with partial results; `audit` provides append-only redacted events; `transport` exposes versioned HTTP and protocol contracts.

See `api/openapi.yaml`, `api/tokenization.proto`, `deploy/kubernetes.yaml`, and `docs/security.md`. `scripts/smoke.sh` demonstrates the complete live flow and exits without printing the recovered plaintext.
