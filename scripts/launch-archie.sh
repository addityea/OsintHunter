#!/usr/bin/env bash
# Start the local NPU model server (only if not already up), then the app.
# The app's shutdown button stops both again; nothing runs persistently.
set -e
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$PATH"
# Where the DSP (Hexagon) side libraries live: GenieX skels + the CDSP shells.
export ADSP_LIBRARY_PATH="$HOME/.local/share/geniex/llama_cpp;$HOME/opt/npu/rt/share/qcom/x1e80100/dsp/cdsp"
# Qualcomm fastrpc v1.0.10 + the two Queue Monitor patches, built under ~/opt/npu/rt2
# (recipe from omarchy-local-ai's llamacpp-hexagon image). It reads the conf.d yaml
# that maps this machine to ~/opt/npu/rt/share/qcom/x1e80100/dsp (shells + skels).
# X1 firmware (CDSP.HT.2.9) runs DSP queues in Queue Monitor mode; the patched
# library only negotiates it when asked (qualcomm/fastrpc#377).
export LD_LIBRARY_PATH="$HOME/opt/npu/rt2/lib:${LD_LIBRARY_PATH:-}"
export DSPQUEUE_QUEUE_MONITOR=2
export GGML_HEXAGON_OPPOLL=0
MODEL="${OSINT_MODEL:-unsloth/Qwen3-4B-Instruct-2507-GGUF:Q4_0}"
PIDF="data/geniex.pid"
mkdir -p data

if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
  echo "model server already running (pid $(cat "$PIDF"))"
elif curl -sf http://127.0.0.1:18181/v1/models >/dev/null 2>&1; then
  echo "model server already up on :18181"
else
  echo "starting model server ($MODEL)..."
  # nctx 2048: on the stock kernel the KV cache must map in one buffer under
  # the DMA limit; 4096's KV (~56 MB) fails fastrpc_mmap even with the
  # queue-monitor patches and kills model load.
  geniex serve "$MODEL" --host 127.0.0.1:18181 --keepalive 120 --nctx 2048 > data/geniex.log 2>&1 &
  echo $! > "$PIDF"
  disown
  for _ in $(seq 1 90); do
    curl -sf http://127.0.0.1:18181/v1/models >/dev/null 2>&1 && break
    sleep 2
  done
  curl -sf http://127.0.0.1:18181/v1/models >/dev/null || { echo "model server did not come up; see data/geniex.log"; tail -5 data/geniex.log; }
fi

exec .venv/bin/python -m app --no-browser
