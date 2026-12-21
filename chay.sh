#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ $EUID == 0 ]]; then echo 'Hãy chạy LukaSec bằng tài khoản thường.' >&2; exit 1; fi
py=.venv/bin/python
if [[ ! -x "$py" ]]; then echo 'Hãy chạy bash cai_dat.sh trước.' >&2; exit 1; fi
source scripts/ai_env.sh
if [[ ${1:-} == --cpu ]]; then export SECURE_WAVE_DEVICE=cpu; shift; fi
case "${1:-}" in
    --demo) export SECURE_WAVE_START_PAGE=demo ;;
    --test|"") ;;
    *) echo 'Cách dùng: bash chay.sh [--cpu] [--demo | --test]' >&2; exit 2 ;;
esac
export SECURE_WAVE_QWEN_BASE_MODEL="${SECURE_WAVE_QWEN_BASE_MODEL:-$PWD/models/Qwen3-1.7B}"
export SECURE_WAVE_QWEN_ADAPTER="${SECURE_WAVE_QWEN_ADAPTER:-$PWD/models/adapter}"
export SECURE_WAVE_RUNTIME=cpu
export HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1
if [[ -s "$SECURE_WAVE_QWEN_BASE_MODEL/model.safetensors.index.json" && -s "$SECURE_WAVE_QWEN_ADAPTER/adapter_model.safetensors" ]] && "$py" -c 'from importlib.util import find_spec; assert all(find_spec(p) for p in ("torch","transformers","peft","xgrammar","accelerate","psutil"))' 2>/dev/null; then
    export SECURE_WAVE_AUTO_QWEN="${SECURE_WAVE_AUTO_QWEN:-1}"
    if [[ ${SECURE_WAVE_DEVICE:-auto} != cpu ]] && timeout 15 "$py" -c 'import torch,sys
sys.exit(0 if torch.cuda.is_available() and torch.cuda.is_bf16_supported(including_emulation=False) and torch.cuda.mem_get_info()[0]>=3*1024**3 else 1)' 2>/dev/null; then
        export SECURE_WAVE_RUNTIME=cuda
    else
        export SECURE_WAVE_DEVICE=cpu
    fi
    if [[ ${1:-} == --test ]]; then exec "$py" scripts/test_qwen.py; fi
else
    export SECURE_WAVE_AUTO_QWEN=0
    if [[ ${1:-} == --test ]]; then
        echo 'Thiếu Qwen, LoRA hoặc thư viện AI. Xem mục Cài AI trong README.md.' >&2
        exit 1
    fi
    echo 'AI cục bộ đang tắt. Bạn có thể quét Wi-Fi hoặc bật AI trong Cài đặt.'
fi
exec "$py" app.py
