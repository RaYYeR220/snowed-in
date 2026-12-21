#!/bin/sh
# Bring up the North Pole Ops demo on a Linux host that already runs an
# OpenShell gateway (v0.1.12) with Snowline registered. Idempotent.
#   CHAT_ID=<telegram chat id> ./deploy/up.sh
set -eu
cd "$(dirname "$0")/.."
: "${CHAT_ID:?set CHAT_ID to the on-call Telegram chat id}"
mkdir -p image/rendered deploy/rendered
sed "s/__ONCALL_CHAT_ID__/$CHAT_ID/g" image/openclaw.template.json5 > image/rendered/openclaw.json
sed "s/__ONCALL_CHAT_ID__/$CHAT_ID/g" deploy/policies/patch-bot.yaml > deploy/rendered/patch-bot.yaml
sed "s/__OPERATOR_CHAT_ID__/$CHAT_ID/g" deploy/courier.yaml > deploy/rendered/courier.yaml
openshell policy lint deploy/rendered/patch-bot.yaml
docker build -q -t localhost/snowed-in-agent:v1 -f image/Dockerfile . >/dev/null
openshell sandbox delete patch-bot >/dev/null 2>&1 || true
openshell sandbox create --name patch-bot --from localhost/snowed-in-agent:v1 \
  --policy deploy/rendered/patch-bot.yaml \
  --provider venice --provider github-public --provider github-fleet --provider telegram-bot \
  --restart-policy on-failure --detach -- /opt/snowed-in/start.sh
openshell sandbox list
