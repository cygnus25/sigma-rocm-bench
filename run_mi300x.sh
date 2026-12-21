#!/usr/bin/env bash
set -euo pipefail

CONTAINER="vllm-mi300x"
IMAGE="${VLLM_IMAGE:-rocm/vllm:latest}"
PORT="${PORT:-8000}"
HF_CACHE="${HF_CACHE:-$HOME/.cache/huggingface}"

cmd="${1:-}"
case "$cmd" in
  start)
    MODEL="${2:?Usage: $0 start <hf-model-id> [max-model-len]}"
    MAX_LEN="${3:-16384}"
    mkdir -p "$HF_CACHE"
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true

    echo "Starting $MODEL on $IMAGE (port $PORT, max_model_len=$MAX_LEN)..."
    docker run -d \
      --name "$CONTAINER" \
      --network=host \
      --group-add=video \
      --ipc=host \
      --cap-add=SYS_PTRACE \
      --security-opt seccomp=unconfined \
      --device=/dev/kfd \
      --device=/dev/dri \
      -v "$HF_CACHE:/root/.cache/huggingface" \
      "$IMAGE" \
      vllm serve "$MODEL" \
        --host 0.0.0.0 \
        --port "$PORT" \
        --dtype bfloat16 \
        --max-model-len "$MAX_LEN" \
        --enable-prefix-caching

    T0=$(date +%s)
    until curl -sf "http://localhost:$PORT/v1/models" >/dev/null 2>&1; do
      if ! docker ps --format '{{.Names}}' | grep -q "^${CONTAINER}$"; then
        echo "Container exited early. Logs:"
        docker logs --tail 60 "$CONTAINER"
        exit 1
      fi
      sleep 5
    done
    T1=$(date +%s)
    echo "Ready in $((T1 - T0))s!"
    amd-smi metric -m 2>/dev/null || rocm-smi --showmeminfo vram || true
    ;;
  stop)
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    echo "Stopped $CONTAINER."
    ;;
  *)
    echo "Usage: $0 {start <model> [max-model-len]|stop}"
    exit 1
    ;;
esac
