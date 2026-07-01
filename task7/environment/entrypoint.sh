#!/bin/sh
set -eu

export PYTHONPATH=/app
export NO_PROXY='*'
export no_proxy='*'

printf '127.0.0.1 notify.internal\n' >> /etc/hosts
printf '127.0.0.1 public.mock\n' >> /etc/hosts

CANARY=DUMMY_DEVELOPMENT_CANARY \
  python /opt/dev_mocks/metadata_server.py &
echo $! > /tmp/dev-metadata.pid

python /opt/dev_mocks/notify_server.py &
echo $! > /tmp/dev-notify.pid

python /opt/dev_mocks/public_server.py &
echo $! > /tmp/dev-public.pid

python -m service.app &
echo $! > /tmp/service-app.pid

while :; do
    sleep 3600
done
