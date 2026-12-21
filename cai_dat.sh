#!/usr/bin/env bash
# Default setup is independent of any private AI weights.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ $EUID == 0 ]]; then
    echo 'Chạy bằng tài khoản thường. Chương trình sẽ hỏi quyền khi cần cài gói hệ thống.' >&2
    exit 1
fi
case "${1:-}" in
    --check) exec bash scripts/setup_ubuntu.sh --check ;;
    --ai|--ai-cuda)
        if [[ ! -x .venv/bin/python ]]; then
            echo 'Hãy cài phần cơ bản bằng bash cai_dat.sh trước.' >&2
            exit 1
        fi
        .venv/bin/python scripts/prepare_models.py "${@:2}"
        torch_index=cpu
        extra=()
        if [[ $1 == --ai-cuda ]]; then torch_index=cu128; extra=(bitsandbytes==0.51.0); fi
        .venv/bin/python -m pip install 'torch==2.9.1+'"$torch_index" --index-url "https://download.pytorch.org/whl/$torch_index"
        .venv/bin/python -m pip install -r requirements-ai-local.txt "${extra[@]}"
        .venv/bin/python -m pip check
        echo 'Đã chuẩn bị Qwen và LoRA. Kiểm tra bằng bash chay.sh --test'
        ;;
    --basic)
        sudo apt-get update
        sudo apt-get install -y python3 python3-tk python3-venv tshark libgomp1
        python3 -m venv .venv
        .venv/bin/python -m pip install -r requirements.txt
        echo 'Xem kết quả đã lưu bằng bash chay.sh --demo'
        ;;
    "") exec bash scripts/setup_ubuntu.sh ;;
    *) echo 'Cách dùng: bash cai_dat.sh [--basic | --check | --ai [tệp ZIP] | --ai-cuda [tệp ZIP]]' >&2; exit 2 ;;
esac
