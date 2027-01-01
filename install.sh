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
    case "$(uname -m)" in
        x86_64) arch=amd64; hash=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 ;;
        aarch64) arch=arm64; hash=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb ;;
        *) echo "Install Go >= 1.23"; exit 1 ;;
    esac
    curl -fLSs "https://go.dev/dl/go1.27.5.linux-$arch.tar.gz" -o "$tmp/go.tgz"
    echo "$hash  $tmp/go.tgz" | sha256sum -c -
    tar -C "$tmp" -xzf "$tmp/go.tgz"
    export PATH="$tmp/go/bin:$PATH"
fi
echo "Building zlmk-tunnel ..."
go build -buildvcs=false -trimpath -o "$tmp/core" ./cmd/zlmk-tunnel
if [[ ${1:-} == selftest ]]; then
    python3 selftest.py "$tmp/core"
else
    python3 manage.py install "$tmp/core"
fi
