"""Generate the portable installer from tracked project files."""
import base64
import hashlib
from pathlib import Path
import subprocess
import textwrap

root = Path(__file__).resolve().parent
archive = subprocess.check_output([
    "git", "archive", "--format=tar.gz", "HEAD", "cmd", "internal", "go.mod",
    "install.sh", "manage.py", "selftest.py", "zlmk-tunnel.service"
], cwd=root)
payload = textwrap.fill(base64.b64encode(archive).decode(), 76)
script = r"""#!/usr/bin/env bash
set -euo pipefail
umask 077
case ${1:-install} in
  install)
    if (( EUID != 0 )); then echo 'Run with sudo or as root.' >&2; exit 1; fi
    if [[ ! -d /run/systemd/system ]]; then echo 'systemd is required.' >&2; exit 1; fi
    if [[ -x /usr/local/bin/zlmk ]]; then exec /usr/local/bin/zlmk </dev/tty; fi
    ;;
  selftest) ;;
  *) echo 'Usage: bash zlmk.sh [install|selftest]' >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
base64 -d > "$work/source.tar.gz" <<'ZLMK_SOURCE'
@PAYLOAD@
ZLMK_SOURCE
echo "@SHA@  $work/source.tar.gz" | sha256sum --check --status || {
  echo 'Incomplete or damaged installer.' >&2
  exit 1
}
missing=()
for name in openssl python3 curl tar; do
  command -v "$name" >/dev/null || missing+=("$name")
done
if (( ${#missing[@]} )); then
  if [[ ${1:-install} != install ]] || ! command -v apt-get >/dev/null; then
    echo "Missing packages: ${missing[*]}" >&2
    exit 1
  fi
  apt-get update </dev/null
  apt-get install -y --no-install-recommends ca-certificates "${missing[@]}" </dev/null
fi
tar -xzf "$work/source.tar.gz" -C "$work"
if [[ ${1:-install} == install ]]; then
  bash "$work/install.sh" install </dev/tty
else
  bash "$work/install.sh" selftest
fi
"""
out = root / "zlmk.sh"
out.write_text(script.replace("@PAYLOAD@", payload).replace("@SHA@", hashlib.sha256(archive).hexdigest()))
out.chmod(0o755)
