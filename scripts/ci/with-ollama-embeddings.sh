#!/usr/bin/env bash
# Run tests against a pinned, loopback-only Ollama embedding server.
set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "Usage: bash $0 <test command> [arguments...]" >&2
    exit 2
fi
if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    echo "The verification Ollama runtime is pinned for Linux x86_64." >&2
    exit 2
fi

version=v0.40.25
archive_sha=48dae470e2cf4a5d42d36dcf8a9364facef4bd277bf2a7a5e7518a9991d4ef99
model=nomic-embed-text
model_tag=$model:v1.5
model_sha=0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f
work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/jw-ollama.XXXXXXXX")
server_pid=
cleanup() {
    local status=$?
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if (( status != 0 )) && [[ -f $work/server.log ]]; then
        tail -80 "$work/server.log" >&2
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

archive=${JW_OLLAMA_ARCHIVE:-$work/ollama.tar.zst}
if [[ -z ${JW_OLLAMA_ARCHIVE:-} ]]; then
    curl --fail --silent --show-error --location --retry 2 --retry-max-time 600 \
        --connect-timeout 20 --max-time 540 --output "$archive" \
        "https://github.com/ollama/ollama/releases/download/$version/ollama-linux-amd64.tar.zst"
fi
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum --check
mkdir "$work/runtime" "$work/home"
tar --zstd --extract --file "$archive" --directory "$work/runtime" \
    --exclude='lib/ollama/cuda*' --exclude='lib/ollama/rocm*' \
    --exclude='lib/ollama/vulkan*'
if [[ $archive == "$work/ollama.tar.zst" ]]; then
    rm -- "$archive"
fi

# Only the local service and its CLI receive OLLAMA_HOST; the rest of the
# pytest suite must retain normal defaults for its chat engine tests.
ollama_host=127.0.0.1:11445
ollama_env=(env "HOME=$work/home" "OLLAMA_HOST=$ollama_host"
    "OLLAMA_MODELS=$work/models" OLLAMA_NO_CLOUD=1)
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,localhost"
export no_proxy="$NO_PROXY"
ollama="$work/runtime/bin/ollama"
if curl --silent --max-time 2 "http://$ollama_host/api/version" >/dev/null; then
    echo "The verification Ollama port is already in use." >&2
    exit 1
fi
"${ollama_env[@]}" "$ollama" serve >"$work/server.log" 2>&1 &
server_pid=$!
for (( attempt=0; attempt<60; attempt++ )); do
    kill -0 "$server_pid"
    if curl --fail --silent --max-time 2 "http://$ollama_host/api/version" >/dev/null; then
        break
    fi
    sleep 1
done
if (( attempt == 60 )); then
    echo "The verification Ollama process did not become ready." >&2
    exit 1
fi

"${ollama_env[@]}" timeout 300 "$ollama" pull "$model_tag"
"${ollama_env[@]}" "$ollama" cp "$model_tag" "$model:latest"
curl --fail --silent --show-error --max-time 5 "http://$ollama_host/api/tags" |
    python3 -c 'import json, sys
models = {m["name"]: m["digest"] for m in json.load(sys.stdin)["models"]}
name, digest = sys.argv[1:]
if models.get(name) != digest:
    sys.exit(f"Expected {name} digest {digest}, got {models.get(name)}")
print(f"Verified local embedding model {name} ({digest})")' "$model:latest" "$model_sha"

JERVIS_TEST_DENSE_OLLAMA_URL="http://$ollama_host" "$@"
