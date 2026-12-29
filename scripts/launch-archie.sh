#!/usr/bin/env bash
# Start the local NPU model server (only if not already up), then the app.
# The app's shutdown button stops both again; nothing runs persistently.
set -e
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
MODEL="${OSINT_MODEL:-unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_0}"
PIDF="data/geniex.pid"
mkdir -p data

if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "model server already running (pid $(cat "$PIDF"))"
elif curl -sf http://127.0.0.1:18181/v1/models >/dev/null 2>&1; then
  echo "model server already up on :18181"
else
  echo "starting model server ($MODEL)..."
  geniex serve "$MODEL" --host 127.0.0.1:18181 --keepalive 120 > data/geniex.log 2>&1 &
  echo $! > "$PIDF"
  disown
  for _ in $(seq 1 90); do
    curl -sf http://127.0.0.1:18181/v1/models >/dev/null 2>&1 && break
    sleep 2
  done
  curl -sf http://127.0.0.1:18181/v1/models >/dev/null || { echo "model server did not come up; see data/geniex.log"; tail -5 data/geniex.log; }
fi

exec .venv/bin/python -m app --no-browser
