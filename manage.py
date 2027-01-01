#!/usr/bin/python3
import base64
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
import socket
import pwd
import grp
import tarfile
import tempfile

DEFAULT_PORTS = "30666=36056/both"

ROOT = Path('/etc/zlmk-link')
BIN = Path('/usr/local/bin/zlmk-link-core')
CLI = BIN.with_name('zlmk-link')
UNIT = Path('/etc/systemd/system/zlmk-link.service')
NAME = UNIT.name
SRC = Path(__file__).resolve().parent


def ask(label, default=''):
    return input(f'{label} [{default}] > ').strip() or default


def port(value):
    if not re.fullmatch('[0-9]{1,5}', str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError('Port must be between 1 and 65535')
    return int(value)


def mappings(spec, carrier):
    seen = set()
    result = []
    for item in spec.split(','):
        m = re.fullmatch(r'([0-9]+)(?:=([0-9]+))?(?:/(tcp|udp|both))?', item.strip())
        if not m:
            raise ValueError('Example: 30666=36056/both')
        a, b, proto = m.groups()
        a, b = port(a), port(b or a)
        proto = proto or 'tcp'
        for kind in (['tcp', 'udp'] if proto == 'both' else [proto]):
            if (a, kind) in seen or carrier in (a, b):
                raise ValueError('Port conflict. Use a separate tunnel port.')
            seen.add((a, kind))
        result.append(f'{a}={b}/{proto}')
    return result


def address(value):
    ip = ipaddress.ip_address(value)
    if ip.is_multicast or ip.is_unspecified:
        raise ValueError('Invalid IP address')
    return f'[{ip}]' if ip.version == 6 else str(ip)


def certificate(folder):
    crt, key = folder/'server.crt', folder/'server.key'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '3650',
                    '-subj', '/CN=zlmk.invalid', '-out', crt, '-keyout', key], check=True)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(crt.read_text())).hexdigest()


def make_config(folder, pair, peer, target, api, listener):
    direction, transport, carrier, spec, token, pin = pair
    if direction not in ('reverse', 'direct') or transport not in ('tlsnomux', 'wssnomux'):
        raise ValueError('Invalid connection type')
    if not all(re.fullmatch('[0-9a-f]{64}', s) for s in (token, pin)):
        raise ValueError('Invalid pairing code')
    carrier = port(carrier)
    ports = mappings(spec, carrier)
    iran = listener == (direction == 'reverse')
    cfg = dict(mode='iran' if iran else 'foreign', direction=direction, transport=transport,
               token=token, sni='zlmk.invalid', api_listen=f'127.0.0.1:{port(api)}',
               api_token=secrets.token_hex(32), pool_min_idle=8)
    if listener:
        cfg.update(listen_addr=f'0.0.0.0:{carrier}', cert_file=str(folder/'server.crt'),
                   key_file=str(folder/'server.key'))
    else:
        cfg.update(remote_addr=f'{address(peer)}:{carrier}', server_pin=pin)
    if iran:
        cfg['ports'] = ports
    else:
        address(target)
        cfg.update(target_host=target, allowed_ports=sorted({int(p.split('=')[1].split('/')[0]) for p in ports}))
    if port(api) in [carrier] + [int(v) for p in ports for v in p.split('/')[0].split('=')]:
        raise ValueError('Status port conflicts with a configured port')
    return cfg


def pairing():
    pair = json.loads((ROOT/'pair.json').read_text())
    print('Keep this pairing code private. Transfer it only to your peer.')
    print(base64.urlsafe_b64encode(json.dumps(pair).encode()).decode())


def choose(label, first, second):
    options = {'1': first, '2': second, first: first, second: second}
    while True:
        value = ask(label, first).lower()
        if value in options:
            return options[value]
        print(f'Choose 1 or 2. Press Enter for {first}.')


def read_port(label, default):
    while True:
        try:
            return port(ask(label, default))
        except ValueError as exc:
            print(exc)


def select():
    print('1) Iran      - set up both servers from Iran')
    print('2) Foreign   - set up both servers from abroad')
    print('3) Manual    - configure this server only')
    print('Quick setup uses root SSH and publishes the Iran relay on all interfaces.')
    while True:
        role = ask('Select this server', '1').lower()
        if role in ('3', 'manual'):
            return None
        if role in ('1', 'iran', '2', 'foreign'):
            break
        print('Choose 1, 2 or 3.')
    iran = role in ('1', 'iran')
    spec = os.environ.get('ZLMK_PORTS', DEFAULT_PORTS)
    carrier = port(os.environ.get('ZLMK_CARRIER', '8445'))
    print('Iran -> foreign:', ', '.join(mappings(spec, carrier)), '| Tunnel TCP', carrier)
    print('Entering the peer IP starts installation on both servers.')
    while True:
        try:
            ip = ipaddress.IPv4Address(input('Foreign server IPv4 > ' if iran else 'Iran server IPv4 > ').strip())
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved):
                break
        except ValueError:
            pass
        print('Enter a reachable IPv4 address.')
    return ('reverse' if iran else 'direct', carrier, spec, str(ip))


def automatic(pair, peer=None):
    if peer:
        for name in ('server.crt', 'server.key'):
            (ROOT/name).touch()
    excluded = {pair[2]}
    for mapping in mappings(pair[3], pair[2]):
        excluded.update(map(int, mapping.split('/')[0].split('=')))
    for api in range(9090, 9190):
        if api in excluded:
            continue
        try:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', api))
            break
        except OSError:
            continue
    else:
        raise ValueError('No free local status port.')
    cfg = make_config(ROOT, pair, peer, '127.0.0.1', api, peer is None)
    (ROOT/'pair.json').write_text(json.dumps(pair))
    (ROOT/'config.json').write_text(json.dumps(cfg, indent=2))
    return cfg


REMOTE = r"""
set -eu
umask 077
test "$(id -u)" = 0 && test -d /run/systemd/system || { echo 'Peer requires root and systemd.' >&2; exit 1; }
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo 'Unsupported peer architecture.' >&2; exit 1 ;;
esac
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
cat > input
if ! command -v python3 >/dev/null; then
    apt-get update && apt-get install -y python3
fi
tar -xf input pair.json package.tar.gz
tar -xzf package.tar.gz "core-$arch" manage.py zlmk-link.service
python3 manage.py receive "core-$arch"
"""


def deploy(ip):
    # Only the pairing data and public distribution travel over SSH.
    with tempfile.TemporaryFile() as data:
        with tarfile.open(fileobj=data, mode='w') as bundle:
            bundle.add(ROOT/'pair.json', arcname='pair.json')
            bundle.add(SRC/'package.tar.gz', arcname='package.tar.gz')
        data.seek(0)
        print(f'Installing on {ip} over SSH...', flush=True)
        try:
            subprocess.run(['ssh', '-T', '-o', 'ConnectTimeout=12', '-o', 'ForwardAgent=no',
                            '-o', 'StrictHostKeyChecking=ask', '-p', str(port(os.getenv('ZLMK_SSH_PORT', '22'))),
                            'root@'+ip, REMOTE], stdin=data, check=True)
        except subprocess.CalledProcessError:
            raise ValueError('SSH setup failed. Check SSH access or use option 3 on both servers.') from None


def receive():
    connection = os.environ.get('SSH_CONNECTION', '').split()
    if len(connection) != 4:
        raise ValueError('Missing SSH connection information.')
    ip = ipaddress.ip_address(connection[0])
    if ip.version == 6:
        ip = ip.ipv4_mapped
    if not ip or ip.is_loopback:
        raise ValueError('Use a direct IPv4 SSH connection.')
    return automatic(json.loads((SRC/'pair.json').read_text()), str(ip))


def wizard():
    side = choose('1) Listener   2) Connect to listener', '1', '2')
    listener = side == '1'
    peer = ''
    if listener:
        direction = choose('1) reverse (Iran listens)   2) direct (foreign listens)', 'reverse', 'direct')
        transport = choose('1) tlsnomux   2) wssnomux', 'tlsnomux', 'wssnomux')
        carrier = read_port('Tunnel TCP port', '8445')
        while True:
            spec = ask('Iran port=foreign port, e.g. 30666=36056/both')
            try:
                mappings(spec, carrier)
                break
            except ValueError as exc:
                print(exc)
        pair = [direction, transport, carrier, spec, secrets.token_hex(32), certificate(ROOT)]
    else:
        raw = getpass.getpass('Pairing code > ').strip()
        pair = json.loads(base64.urlsafe_b64decode(raw))
        if not isinstance(pair, list) or len(pair) != 6:
            raise ValueError('Invalid pairing code')
        peer = str(ipaddress.IPv4Address(ask('Listener IPv4')))
        for name in ('server.crt', 'server.key'):
            (ROOT/name).touch()
    iran = listener == (pair[0] == 'reverse')
    target = '' if iran else ask('Foreign target IP', '127.0.0.1')
    api = read_port('Local status port', '9090')
    cfg = make_config(ROOT, pair, peer, target, api, listener)
    print(cfg['mode'], cfg['direction'], cfg['transport'], 'TCP', pair[2], mappings(pair[3], port(pair[2])))
    print('Iran relay ports listen on all interfaces. Restrict access with your firewall.')
    if ask('Install? y/n', 'n') != 'y':
        raise ValueError('Cancelled')
    (ROOT/'pair.json').write_text(json.dumps(pair))
    (ROOT/'config.json').write_text(json.dumps(cfg, indent=2))
    return cfg


def request(cfg, action):
    conn = http.client.HTTPConnection(cfg['api_listen'], timeout=22)
    try:
        conn.request('GET', '/api/'+action, headers={'Authorization': 'Bearer '+cfg['api_token']})
        res = conn.getresponse()
        data = res.read()
        if res.status != 200:
            raise ValueError(f'HTTP {res.status} {data.decode().strip()}')
        return json.loads(data)
    finally:
        conn.close()


def check(cfg):
    stats = request(cfg, 'status')['stats']
    print('Idle:', stats['idle_pool'], 'Auth failures:', stats['auth_failures'])
    if cfg['mode'] == 'iran':
        print('Tunnel round trip OK:', request(cfg, 'test')['round_trip_ms'], 'ms')
    else:
        print('Local service running. Run sudo zlmk-link test on Iran for a round trip.')


def system(*args):
    subprocess.run(['systemctl', *args], check=True)


def service_gid():
    name = 'zlmk-link'
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        subprocess.run(['useradd', '--system', '--user-group', '--no-create-home',
                        '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', name], check=True)
        user = pwd.getpwnam(name)
    group = grp.getgrnam(name)
    if (user.pw_uid == 0 or user.pw_gid != group.gr_gid or group.gr_gid == 0
            or user.pw_shell != '/usr/sbin/nologin' or user.pw_dir != '/nonexistent'
            or set(group.gr_mem) - {name}):
        raise ValueError('Existing zlmk-link account is not a dedicated service account.')
    return group.gr_gid


def grant_service_access():
    gid = service_gid()
    for name in ('config.json', 'server.crt', 'server.key'):
        path = ROOT/name
        os.chown(path, -1, gid)
        path.chmod(0o640)
    os.chown(ROOT, -1, gid)
    ROOT.chmod(0o710)


def start_service():
    system('daemon-reload')
    try:
        system('enable', '--now', NAME)
    except subprocess.CalledProcessError:
        subprocess.run(['systemctl', 'status', NAME, '--no-pager', '--full'], check=False)
        if shutil.which('systemd-analyze'):
            subprocess.run(['systemd-analyze', 'verify', str(UNIT)], check=False)
        raise


def install(core, remote=False):
    existing = [str(p) for p in (ROOT, CLI, BIN, UNIT) if p.exists() or p.is_symlink()]
    if existing:
        raise ValueError('Existing ZLMK Link files left untouched: ' + ', '.join(existing))
    quick = None if remote else select()
    ROOT.mkdir(mode=0o700)
    try:
        if remote:
            cfg = receive()
        elif quick:
            direction, carrier, spec, ip = quick
            cfg = automatic([direction, 'tlsnomux', carrier, spec, secrets.token_hex(32), certificate(ROOT)])
        else:
            cfg = wizard()
        grant_service_access()
        if not BIN.parent.exists():
            BIN.parent.mkdir(parents=True)
            BIN.parent.chmod(0o755)
        for src, dst, mode in [(core, BIN, 0o755), (__file__, CLI, 0o755),
                               (SRC/NAME, UNIT, 0o644)]:
            shutil.copyfile(src, dst)
            dst.chmod(mode)
        start_service()
        for _ in range(30):
            try:
                request(cfg, 'health')
                break
            except OSError:
                time.sleep(.2)
        else:
            subprocess.run(['journalctl', '-u', NAME, '-n', '15', '--no-pager'], check=False)
            raise ValueError('Startup failed. Check journalctl -u zlmk-link')
        if quick:
            deploy(ip)
    except BaseException:
        if UNIT.exists():
            subprocess.run(['systemctl', 'disable', '--now', NAME])
        for path in (UNIT, BIN, CLI):
            path.unlink(missing_ok=True)
        shutil.rmtree(ROOT)
        subprocess.run(['systemctl', 'daemon-reload'])
        raise
    print('Installed. Manage with sudo zlmk-link')
    if quick or remote:
        if cfg['mode'] == 'iran':
            try:
                check(cfg)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                print(f'Tunnel not ready ({exc}). Check TCP {json.loads((ROOT/"pair.json").read_text())[2]} and run zlmk-link test on Iran.', file=sys.stderr)
    elif 'listen_addr' in cfg:
        pairing()


def main():
    os.umask(0o077)
    if os.geteuid():
        raise ValueError('Run as root or use sudo')
    cmd = sys.argv[1] if len(sys.argv) > 1 else ask('test / status / code / restart / stop / start / logs / remove', 'test')
    if cmd in ('install', 'receive') and len(sys.argv) == 3 and Path(__file__).resolve() != CLI:
        return install(sys.argv[2], remote=cmd=='receive')
    cfg = json.loads((ROOT/'config.json').read_text())
    if cmd == 'test':
        check(cfg)
    elif cmd == 'status':
        print(json.dumps(request(cfg, 'status'), indent=2))
    elif cmd == 'code':
        pairing()
    elif cmd in ('start', 'restart', 'stop'):
        system(cmd, NAME)
    elif cmd == 'logs':
        subprocess.run(['journalctl', '-u', NAME, '-n', '60', '--no-pager'], check=True)
    elif cmd == 'remove':
        if ask('Type remove to delete this service, keys and settings') == 'remove':
            system('disable', '--now', NAME)
            for path in (UNIT, BIN, CLI):
                path.unlink()
            for name in ('pair.json', 'config.json', 'server.crt', 'server.key'):
                (ROOT/name).unlink(missing_ok=True)
            system('daemon-reload')
            if not any(ROOT.iterdir()):
                ROOT.rmdir()
    else:
        raise ValueError('Invalid option')


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, http.client.HTTPException) as e:
        sys.exit(f'Error: {e}')
