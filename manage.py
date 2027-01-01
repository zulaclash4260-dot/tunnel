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

ROOT = Path('/etc/zlmk-tunnel')
BIN = Path('/usr/local/bin/zlmk-tunnel')
CLI = BIN.with_name('zlmk')
UNIT = Path('/etc/systemd/system/zlmk-tunnel.service')
NAME = UNIT.name
SRC = Path(__file__).resolve().parent


def ask(label, default=''):
    return input(f'{label} [{default}] > ').strip() or default


def port(value):
    if not re.fullmatch('[0-9]{1,5}', str(value)) or not 1 <= int(value) <= 65535:
        raise ValueError('پورت باید بین 1 و 65535 باشد')
    return int(value)


def mappings(spec, carrier):
    seen = set()
    result = []
    for item in spec.split(','):
        m = re.fullmatch(r'([0-9]+)(?:=([0-9]+))?(?:/(tcp|udp|both))?', item.strip())
        if not m:
            raise ValueError('نمونه پورت مجاز 40001=10401/both')
        a, b, proto = m.groups()
        a, b = port(a), port(b or a)
        proto = proto or 'tcp'
        for kind in (['tcp', 'udp'] if proto == 'both' else [proto]):
            if (a, kind) in seen or carrier in (a, b):
                raise ValueError('تداخل پورت‌ها با یکدیگر یا با پورت تونل')
            seen.add((a, kind))
        result.append(f'{a}={b}/{proto}')
    return result


def address(value):
    ip = ipaddress.ip_address(value)
    if ip.is_multicast or ip.is_unspecified:
        raise ValueError('IP نامعتبر')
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
        raise ValueError('نوع اتصال نامعتبر')
    if not all(re.fullmatch('[0-9a-f]{64}', s) for s in (token, pin)):
        raise ValueError('کد اتصال نامعتبر')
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
        raise ValueError('پورت وضعیت با پورت‌های دیگر تداخل دارد')
    return cfg


def pairing():
    pair = json.loads((ROOT/'pair.json').read_text())
    print('کد محرمانه اتصال را فقط به سرور دوم منتقل کنید')
    print(base64.urlsafe_b64encode(json.dumps(pair).encode()).decode())


def choose(label, first, second):
    options = {'1': first, '2': second, first: first, second: second}
    while True:
        value = ask(label, first).lower()
        if value in options:
            return options[value]
        print(f'فقط 1 یا 2 را بزنید. Enter برای {first}')


def read_port(label, default):
    while True:
        try:
            return port(ask(label, default))
        except ValueError as exc:
            print(exc)


def wizard():
    side = choose('1) سرور اول (شنونده)   2) سرور دوم (اتصال به اول)', '1', '2')
    listener = side == '1'
    peer = ''
    if listener:
        direction = choose('جهت اتصال  1) reverse (اول ایران)  2) direct (اول خارج)', 'reverse', 'direct')
        transport = choose('نوع ارتباط  1) tlsnomux  2) wssnomux', 'tlsnomux', 'wssnomux')
        carrier = read_port('پورت TCP ارتباط دو سرور، جدا از پورت سرویس', '8445')
        while True:
            spec = ask('ورودی ایران=مقصد خارج، مثل 40001=10401/both,8080/tcp')
            try:
                mappings(spec, carrier)
                break
            except ValueError as exc:
                print(exc)
        pair = [direction, transport, carrier, spec, secrets.token_hex(32), certificate(ROOT)]
    else:
        raw = getpass.getpass('کد اتصال سرور اول > ').strip()
        pair = json.loads(base64.urlsafe_b64decode(raw))
        if not isinstance(pair, list) or len(pair) != 6:
            raise ValueError('کد نامعتبر')
        peer = str(ipaddress.IPv4Address(ask('IPv4 سرور اول')))
        for name in ('server.crt', 'server.key'):
            (ROOT/name).touch()
    iran = listener == (pair[0] == 'reverse')
    target = '' if iran else ask('IP سرویس مقصد روی سرور خارج', '127.0.0.1')
    api = read_port('پورت محلی وضعیت', '9090')
    cfg = make_config(Path('/run/credentials')/NAME, pair, peer, target, api, listener)
    print(cfg['mode'], cfg['direction'], cfg['transport'], 'TCP', pair[2], mappings(pair[3], port(pair[2])))
    print('پورت‌های ورودی ایران روی تمام رابط‌ها باز می‌شوند. فایروال را محدود کنید.')
    if ask('نصب شود؟ y/n', 'n') != 'y':
        raise ValueError('لغو شد')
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
        print('رفت‌وبرگشت موفق', request(cfg, 'test')['round_trip_ms'], 'ms')
    else:
        print('سرویس محلی فعال است. تست کامل را روی ایران اجرا کنید: sudo zlmk test')


def system(*args):
    subprocess.run(['systemctl', *args], check=True)


def install(core):
    if any(p.exists() or p.is_symlink() for p in (ROOT, CLI, BIN, UNIT)):
        raise ValueError('مسیر نصب از قبل وجود دارد. برای مدیریت از sudo zlmk استفاده کنید')
    ROOT.mkdir(mode=0o700)
    try:
        cfg = wizard()
        BIN.parent.mkdir(parents=True, exist_ok=True)
        for src, dst, mode in [(core, BIN, 0o755), (__file__, CLI, 0o755),
                               (SRC/NAME, UNIT, 0o644)]:
            shutil.copyfile(src, dst)
            dst.chmod(mode)
        system('daemon-reload')
        system('enable', '--now', NAME)
        for _ in range(30):
            try:
                request(cfg, 'health')
                break
            except OSError:
                time.sleep(.2)
        else:
            raise ValueError('سرویس شروع نشد. journalctl -u zlmk-tunnel را ببینید')
    except BaseException:
        if UNIT.exists():
            subprocess.run(['systemctl', 'disable', '--now', NAME])
        for path in (UNIT, BIN, CLI):
            path.unlink(missing_ok=True)
        shutil.rmtree(ROOT)
        subprocess.run(['systemctl', 'daemon-reload'])
        raise
    print('نصب انجام شد. مدیریت: sudo zlmk')
    if 'listen_addr' in cfg:
        pairing()


def main():
    os.umask(0o077)
    if os.geteuid():
        raise ValueError('با sudo اجرا کنید')
    cmd = sys.argv[1] if len(sys.argv) > 1 else ask('test / status / code / restart / stop / start / logs / remove', 'test')
    if cmd == 'install' and len(sys.argv) == 3 and Path(__file__).resolve() != CLI:
        return install(sys.argv[2])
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
        if ask('برای حذف سرویس، کلید و تنظیمات remove بنویسید') == 'remove':
            system('disable', '--now', NAME)
            for path in (UNIT, BIN, CLI):
                path.unlink()
            for name in ('pair.json', 'config.json', 'server.crt', 'server.key'):
                (ROOT/name).unlink(missing_ok=True)
            system('daemon-reload')
            if not any(ROOT.iterdir()):
                ROOT.rmdir()
    else:
        raise ValueError('گزینه نامعتبر')


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, ValueError, TypeError, subprocess.CalledProcessError, http.client.HTTPException) as e:
        sys.exit(f'خطا: {e}')
