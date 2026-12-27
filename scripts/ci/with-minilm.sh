#!/usr/bin/env bash
# Run tests with the pinned MiniLM safetensors snapshot, not a live hub download.
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "Usage: bash $0 <test command> [arguments...]" >&2
    exit 2
fi

revision=1110a243fdf4706b3f48f1d95db1a4f5529b4d41
source_url=https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/$revision
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
manifest=$script_dir/minilm-model.sha256
model_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/jw-minilm.XXXXXXXX")
trap 'rm -rf -- "$model_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

while read -r _digest file; do
    target=$model_dir/$file
    mkdir -p -- "$(dirname -- "$target")"
    curl --fail --silent --show-error --location --proto '=https' \
        --retry 2 --connect-timeout 20 --max-time 120 \
        --output "$target" "$source_url/$file?download=true"
done < "$manifest"
(cd -- "$model_dir" && sha256sum --strict --check "$manifest")

JERVIS_TEST_MINILM_DIR="$model_dir" "$@"
