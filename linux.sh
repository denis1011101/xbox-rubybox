#!/usr/bin/env bash
# Build the same CPU backend for a local test. No network listener on external interfaces.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
fetch() {
    local name=$1 dest=$2 url hash
    read -r url hash < <(python3 -c 'import json,sys; item=json.load(open("sources.json"))[sys.argv[1]]; print(item["url"],item["sha256"])' "$name")
    if ! echo "$hash  $dest" | sha256sum --check --status 2>/dev/null; then
        curl --fail --location --retry 3 "$url" -o "$dest.download"
        echo "$hash  $dest.download" | sha256sum --check
        mv "$dest.download" "$dest"
    fi
}
fetch llama build/llama.tar.gz
fetch model model.gguf
fetch license model-license.txt
tar -xzf build/llama.tar.gz -C build
src="$PWD/build/llama.cpp-b6500"
cp "$src/LICENSE" llama-license.txt
cmake -C cpu.cmake -S "$src" -B build/linux
cmake --build build/linux --target llama -j 4
export CGO_ENABLED=1
export CGO_CFLAGS="\"-I$src/include\" \"-I$src/ggml/include\""
export CGO_LDFLAGS="\"-L$PWD/build/linux/src\" \"-L$PWD/build/linux/ggml/src\""
export RUBYBOX_TEST_MODEL="$PWD/model.gguf"
go test -race -count=1 ./internal/... ./ask ./cmd/...
go test -count=1 -tags llama ./engine
go build -tags llama -o build/engine ./engine
go build -o rubyask ./ask
go build -o xbox ./cmd/xbox
go build -o xbox-mailbox ./cmd/xbox-mailbox
echo 'Run ./build/engine model.gguf to listen on 127.0.0.1:8743'
