#!/bin/sh
set -eu
base=${BASE_URL:-http://127.0.0.1:18034}
curl -fsS "$base/healthz" >/dev/null
body=$(curl -fsS -X POST "$base/api/v1/tokenize" -H 'content-type: application/json' -d '{"NamespaceID":"ns_demo","PolicyID":"policy_card","Value":"4111111111111111","IdempotencyKey":"smoke-1","Actor":"smoke","Purpose":"support"}')
token=$(printf '%s' "$body" | sed -n 's/.*"TokenID":"\([^"]*\)".*/\1/p')
test -n "$token"
req=$(curl -fsS -X POST "$base/api/v1/detokenization-requests" -H 'content-type: application/json' -d "{\"TokenID\":\"$token\",\"NamespaceID\":\"ns_demo\",\"Purpose\":\"support\",\"Requester\":\"alice\"}")
rid=$(printf '%s' "$req" | sed -n 's/.*"ID":"\([^"]*\)".*/\1/p')
curl -fsS -X POST "$base/api/v1/detokenization-requests/$rid/approve" -H 'content-type: application/json' -d '{"Approver":"bob"}' >/dev/null
curl -fsS -X POST "$base/api/v1/detokenization-requests/$rid/resolve" -H 'content-type: application/json' -d '{"Actor":"carol"}' >/dev/null
curl -fsS -X POST "$base/api/v1/keys/kms-demo/rotate" >/dev/null
curl -fsS -X POST "$base/api/v1/tokens/$token/revoke" >/dev/null
printf 'smoke ok: tokenize detokenize rotate revoke\n'
