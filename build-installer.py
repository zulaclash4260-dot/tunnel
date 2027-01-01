"""Generate the portable installer from tracked project files."""
import base64
import hashlib
from pathlib import Path
import subprocess
import gzip
import io
import os
import tarfile
import tempfile

root = Path(__file__).resolve().parent
buf = io.BytesIO()
with tempfile.TemporaryDirectory() as tmp, tarfile.open(fileobj=buf, mode='w') as package:
    paths = [root / name for name in ('manage.py', 'selftest.py', 'zlmk-link.service')]
    for arch in ('amd64', 'arm64'):
        binary = Path(tmp) / ('core-' + arch)
        subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w',
                        '-o', binary, './cmd/zlmk-tunnel'], cwd=root, check=True,
                       env=dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0'))
        paths.append(binary)
    for path in paths:
        info = tarfile.TarInfo(path.name)
        info.size = path.stat().st_size
        info.mode = 0o700 if path.name.startswith('core-') else 0o600
        with path.open('rb') as src:
            package.addfile(info, src)
archive = gzip.compress(buf.getvalue(), compresslevel=6, mtime=0)
payload = base64.encodebytes(archive).decode().rstrip()
script = r"""#!/usr/bin/env bash
set -euo pipefail
umask 077
stage="platform"
trap 'echo "ZLMK failed at: $stage" >&2' ERR
case "$(uname -sm)" in
  "Linux x86_64") arch=amd64 ;;
  "Linux aarch64"|"Linux arm64") arch=arm64 ;;
  *) echo "Unsupported platform: $(uname -sm)" >&2; exit 1 ;;
esac
echo "[1/3] ZLMK Linux $arch | bundled binary"
case ${1:-install} in
  install)
    if (( EUID != 0 )); then echo 'Run with sudo or as root.' >&2; exit 1; fi
    if [[ ! -d /run/systemd/system ]]; then echo 'systemd is required.' >&2; exit 1; fi
    if [[ -x /usr/local/bin/zlmk-link ]]; then exec /usr/local/bin/zlmk-link </dev/tty; fi
    ;;
  selftest) ;;
  *) echo 'Usage: bash zlmk.sh [install|selftest]' >&2; exit 2 ;;
esac
stage="archive verification"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
base64 -d > "$work/package.tar.gz" <<'ZLMK_SOURCE'
@PAYLOAD@
ZLMK_SOURCE
echo "@SHA@  $work/package.tar.gz" | sha256sum --check --status || {
  echo 'Incomplete or damaged installer.' >&2
  exit 1
}
stage="system dependencies"
echo "[2/3] Checking packages"
missing=()
for name in openssl python3 tar gzip; do
  command -v "$name" >/dev/null || missing+=("$name")
done
if [[ ${1:-install} == install ]] && ! command -v ssh >/dev/null; then
  missing+=(openssh-client)
fi
if (( ${#missing[@]} )); then
  if [[ ${1:-install} != install ]] || ! command -v apt-get >/dev/null; then
    echo "Missing packages: ${missing[*]}" >&2
    exit 1
  fi
  apt-get update </dev/null
  apt-get install -y --no-install-recommends ca-certificates "${missing[@]}" </dev/null
fi
stage="extracting $arch"
tar -xzf "$work/package.tar.gz" -C "$work" "core-$arch" manage.py selftest.py zlmk-link.service
stage="${1:-install}"
echo "[3/3] ZLMK $stage"
if [[ ${1:-install} == install ]]; then
  python3 "$work/manage.py" install "$work/core-$arch" </dev/tty
else
  python3 "$work/selftest.py" "$work/core-$arch"
fi
"""
out = root / "zlmk.sh"
out.write_text(script.replace("@PAYLOAD@", payload).replace("@SHA@", hashlib.sha256(archive).hexdigest()))
out.chmod(0o755)
