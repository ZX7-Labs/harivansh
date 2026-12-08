#!/usr/bin/env bash
set -euo pipefail

bash -n scripts/validate-noerith-sha.sh
bash -n scripts/checkout-noerith-private.sh
bash -n scripts/run-noerith-verification.sh

# Public-controller checkout must be source-free before ANY private
# credential is resolved. No private source fixture is used here.
python3 scripts/check-noerith-public-relay.py --self-test
python3 scripts/check-noerith-public-relay.py
grep -Fq 'env -u PRIVATE_READ_TOKEN -u GITHUB_TOKEN -u GH_TOKEN' scripts/checkout-noerith-private.sh
grep -Fq 'python3 scripts/check-noerith-public-relay.py' scripts/checkout-noerith-private.sh
python3 - <<'PY'
from pathlib import Path
body = Path("scripts/checkout-noerith-private.sh").read_text()
assert body.index("env -u PRIVATE_READ_TOKEN") < body.index('PRIVATE_READ_TOKEN="${PRIVATE_READ_TOKEN:-}"')
print("NOERITH_PUBLIC_RELAY_SECRETLESS_GUARD_ORDER=PASS")
PY

grep -Fxq 'PRIVATE_REPOSITORY="ZX7-Labs/NOERITH"' scripts/checkout-noerith-private.sh
grep -Fq 'fetch -q --no-tags --depth=1' scripts/checkout-noerith-private.sh
grep -Fq 'rev-parse HEAD' scripts/checkout-noerith-private.sh
grep -Fq 'python3 tools/verify_linux_oci_sandbox.py --self-test-only' scripts/run-noerith-verification.sh
grep -Fq 'python3 tools/verify_isolated_std_crate.py crates/noerith-sandbox-oci' scripts/run-noerith-verification.sh
grep -Fq 'rustup toolchain install 1.98.1' scripts/run-noerith-verification.sh
grep -Fq 'TARGET_SHA="${TARGET_SHA:?TARGET_SHA required}"' scripts/checkout-noerith-private.sh
grep -Fq 'TARGET_SHA="${TARGET_SHA:?TARGET_SHA required}"' scripts/run-noerith-verification.sh

workflow=".github/workflows/noerith-private-verify.yml"
grep -Fq 'openssl cms -encrypt -binary -aes256' "$workflow"
grep -Fq 'certs/noerith-s05-evidence-recipient.pem' "$workflow"
grep -Fq 'uses: actions/upload-artifact@v4' "$workflow"
grep -Fq 'path: ${{ runner.temp }}/noerith-s05-evidence.cms' "$workflow"
grep -Fq 'retention-days: 1' "$workflow"
grep -Fq 'set +e' "$workflow"
if grep -E '^[[:space:]]*path:.*(noerith-s05-bundle|noerith-s05-evidence\.tar|qualification\.log|pull\.log)' "$workflow"; then
  echo "NOERITH_RELAY_PRIVACY_CONTRACT_FAILED" >&2
  exit 1
fi

if grep -R -n -E 'set -x|cat .*\.log|tail .*\.log|tee .*\.log|actions/upload-artifact|gh .*upload' scripts; then
  echo "NOERITH_RELAY_PRIVACY_CONTRACT_FAILED" >&2
  exit 1
fi

# Source-private workflows load an authenticated read-only credential. Enforce
# already qualified, exact GitHub action identities, not mutable v4 tags.
# Do not change the original encrypted-artifact contract or private source.
python3 - <<'PY'
import pathlib, re
flows = {
    ".github/workflows/noerith-owner-fido2-source-private-20261207.yml": (
        "actions/checkout",
    ),
    ".github/workflows/noerith-exact-source-quick-preflight-20261206.yml": (
        "actions/checkout",
    ),
    ".github/workflows/noerith-q03-exact-private-rust-20261018.yml": (
        "actions/checkout", "actions/upload-artifact",
    ),
    ".github/workflows/noerith-s05-real-oci-source-private-20261206.yml": (
        "actions/checkout", "actions/upload-artifact",
    ),
}
pins = {
    "actions/checkout": "11d5960a326750d5838078e36cf38b85af677262",
    "actions/upload-artifact": "ea165f8d65b6e75b540449e92b4886f43607fa02",
}
for path, expected in flows.items():
    body = pathlib.Path(path).read_text(encoding="utf-8")
    actual = []
    for line in body.splitlines():
        m = re.match(r"^\s+(?:-\s+)?uses:\s+(\S+)(?:\s+#.*)?$", line)
        if m:
            actual.append(m.group(1))
    wanted = [f"{name}@{pins[name]}" for name in expected]
    if actual != wanted:
        raise SystemExit("NOERITH_SOURCE_PRIVATE_ACTION_PIN_CONTRACT_FAILED")
    if not re.search(r"(?m)^permissions:\n  contents: read$", body):
        raise SystemExit("NOERITH_SOURCE_PRIVATE_READ_ONLY_PERMISSIONS_FAILED")
    if "pull_request_target:" in body or "workflow_run:" in body:
        raise SystemExit("NOERITH_SOURCE_PRIVATE_UNTRUSTED_TRIGGER_FAILED")
    if "persist-credentials: false" not in body:
        raise SystemExit("NOERITH_SOURCE_PRIVATE_PERSISTED_CREDENTIAL_FAILED")
print("NOERITH_SOURCE_PRIVATE_IMMUTABLE_ACTIONS=PASS")
PY

valid_sha=0123456789abcdef0123456789abcdef01234567
set +e
TARGET_SHA="$valid_sha" PRIVATE_READ_TOKEN='' RUNNER_TEMP="${RUNNER_TEMP:-/tmp}/noerith-missing-secret"   bash scripts/checkout-noerith-private.sh >/tmp/noerith-missing-secret.out 2>&1
status=$?
set -e

test "$status" -eq 65
grep -Fxq 'NOERITH_VERIFY_ACCESS_MISSING_CREDENTIAL' /tmp/noerith-missing-secret.out
if grep -Fq 'oyzitjfzj/NOERITH.git' /tmp/noerith-missing-secret.out; then
  echo "NOERITH_RELAY_PRIVACY_CONTRACT_FAILED" >&2
  exit 1
fi
