# Security model

- The memory key provider is explicitly non-production and generates 256-bit keys with `crypto/rand`.
- Vault values use AES-256-GCM. Deterministic values and offline verification use HMAC-SHA-256.
- Tokens are opaque references; ciphertext is never returned by REST.
- Detokenization requires purpose, requester, a second approver, an unexpired single-use authorization, and a distinct resolver.
- Revoked mappings and frozen namespaces fail closed. Audit records contain identifiers only.
- Real deployments must add mTLS, workload identity, durable append-only audit signing, per-tenant limits, HSM envelope encryption, backup wrapping and fencing-token persistence.
