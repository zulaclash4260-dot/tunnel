#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
umask 077
if [[ ${1:-} != selftest ]]; then
    (( EUID == 0 )) || { echo "sudo bash install.sh"; exit 1; }
    [[ -d /run/systemd/system ]] || { echo "systemd required"; exit 1; }
    if [[ -x /usr/local/bin/zlmk ]]; then
        exec /usr/local/bin/zlmk
    fi
fi
for tool in openssl python3; do
    command -v "$tool" >/dev/null || { echo "Missing: $tool"; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GOTOOLCHAIN=local CGO_ENABLED=0
if ! go version 2>/dev/null | grep -Eq ' go1\.(2[3-9]|[3-9][0-9])([. ]|$)'; then
    echo "Using bundled ZLMK binary (no Go download)."
    exec bash ./zlmk.sh "$@"
fi
echo "Building zlmk-tunnel ..."
go build -buildvcs=false -trimpath -o "$tmp/core" ./cmd/zlmk-tunnel
if [[ ${1:-} == selftest ]]; then
    python3 selftest.py "$tmp/core"
else
    python3 manage.py install "$tmp/core"
fi
