#!/usr/bin/env bash
# Synthetic demo. Use only against the local receiver.
set -euo pipefail
: "${WEBHOOK_SECRET:?Set WEBHOOK_SECRET in the shell; do not commit it.}"
port="${WEBHOOK_PORT:-8088}"
body='{"id":"demo-001","type":"demo.created","payload":{"label":"fictional"}}'
read -r ts nonce sig < <(BODY="$body" python3 - <<'PY'
import base64, hashlib, hmac, os, secrets, time
ts = str(int(time.time()))
nonce = secrets.token_urlsafe(18)
key = base64.urlsafe_b64decode(os.environ["WEBHOOK_SECRET"] + "=" * (-len(os.environ["WEBHOOK_SECRET"]) % 4))
message = f"webhook-guard-v1\n{ts}\n{nonce}\n".encode() + os.environ["BODY"].encode()
print(ts, nonce, hmac.new(key, message, hashlib.sha256).hexdigest())
PY
)
curl --silent --show-error --fail-with-body -i \
    -X POST "http://127.0.0.1:$port/webhooks" \
    -H "Content-Type: application/json" \
    -H "X-Webhook-Timestamp: $ts" \
    -H "X-Webhook-Nonce: $nonce" \
    -H "X-Webhook-Signature: $sig" \
    --data-binary "$body"
