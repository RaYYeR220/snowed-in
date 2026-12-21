#!/bin/sh
# Start the OpenClaw gateway inside the sandbox. State lives under /sandbox.
set -eu
mkdir -p "$HOME/.openclaw" "$HOME/workspace"
[ -f "$HOME/.openclaw/openclaw.json" ] || cp /opt/snowed-in/openclaw.json "$HOME/.openclaw/openclaw.json"
exec openclaw gateway --port 18789 --bind loopback
