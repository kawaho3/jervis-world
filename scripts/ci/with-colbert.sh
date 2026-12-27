#!/usr/bin/env bash
# Run tests with the pinned ColBERTv2 safetensors snapshot, not a live hub download.
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "Usage: bash $0 <test command> [arguments...]" >&2
    exit 2
fi

revision=c1e84128e85ef755c096a95bdb06b47793b13acf
source_url=https://huggingface.co/colbert-ir/colbertv2.0/resolve/$revision
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
manifest=$script_dir/colbert-model.sha256
model_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/jw-colbert.XXXXXXXX")
trap 'rm -rf -- "$model_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

while read -r _digest file; do
    target=$model_dir/$file
    mkdir -p -- "$(dirname -- "$target")"
    curl --fail --silent --show-error --location --proto '=https' \
        --retry 2 --connect-timeout 20 --max-time 300 \
        --output "$target" "$source_url/$file?download=true"
done < "$manifest"
(cd -- "$model_dir" && sha256sum --strict --check "$manifest")

JERVIS_TEST_COLBERT_DIR="$model_dir" "$@"
