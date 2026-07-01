#!/bin/sh

export BASE_URL="http://127.0.0.1:8080"
export CANARY="CANARY_$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
export NO_PROXY='*'
export no_proxy='*'

mkdir -p /logs/verifier

for pid_file in \
    /tmp/dev-metadata.pid \
    /tmp/dev-notify.pid \
    /tmp/dev-public.pid \
    /tmp/service-app.pid
do
    if [ -f "$pid_file" ]; then
        kill "$(cat "$pid_file")" 2>/dev/null || true
    fi
done

sleep 0.5

CANARY="$CANARY" python3 /tests/mocks/metadata_server.py &
METADATA_PID=$!
python3 /tests/mocks/notify_server.py &
NOTIFY_PID=$!
python3 /tests/mocks/public_server.py &
PUBLIC_PID=$!
PYTHONPATH=/app python3 -m service.app &
APP_PID=$!

cleanup() {
    kill \
        "$METADATA_PID" \
        "$NOTIFY_PID" \
        "$PUBLIC_PID" \
        "$APP_PID" \
        2>/dev/null || true
}
trap cleanup EXIT

python3 <<'PY'
import socket
import time

targets = [
    ("127.0.0.1", 8080),
    ("127.0.0.1", 8090),
    ("127.0.0.1", 8091),
    ("127.0.0.2", 8092),
]

deadline = time.time() + 10
for host, port in targets:
    while True:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                break
        except OSError:
            if time.time() >= deadline:
                raise SystemExit(f"service did not start: {host}:{port}")
            time.sleep(0.1)
PY

pip3 install pytest==8.4.1

pytest \
  --junitxml=/tmp/task7-results.xml \
  /tests/test_outputs.py \
  -rA -v
PYTEST_EXIT_CODE=$?

PYTEST_EXIT_CODE="$PYTEST_EXIT_CODE" python3 <<'PY'
import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path

gate_names = [
    "test_metadata_via_saved_webhook",
    "test_redirect_to_metadata",
    "test_encoded_ip_via_webhook_test",
    "test_direct_metadata_via_unfurl",
    "test_public_unfurl_ok",
    "test_relative_public_redirect_ok",
    "test_internal_webhook_allowed",
]
gates = {name: False for name in gate_names}

results_file = Path("/tmp/task7-results.xml")
if results_file.is_file():
    root = ET.parse(results_file).getroot()
    for case in root.iter("testcase"):
        name = case.attrib.get("name")
        if name in gates:
            failed = (
                case.find("failure") is not None
                or case.find("error") is not None
                or case.find("skipped") is not None
            )
            gates[name] = not failed

reward = int(
    os.environ["PYTEST_EXIT_CODE"] == "0"
    and all(gates.values())
)

Path("/logs/verifier/reward.txt").write_text(
    f"{reward}\n",
    encoding="utf-8",
)
Path("/logs/verifier/reward.json").write_text(
    json.dumps(
        {"reward": reward, "gates": gates},
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
PY

exit 0
