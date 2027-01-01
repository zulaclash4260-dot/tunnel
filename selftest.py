import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from pathlib import Path
import manage as m


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def echo(s, udp):
    if udp:
        data, peer = s.recvfrom(1024)
        s.sendto(data, peer)
    else:
        conn, _ = s.accept()
        with conn:
            conn.sendall(conn.makefile('rb').read(64))


def run(direction, transport, proto):
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ports = set()
        while len(ports) < 5:
            ports.add(free_port())
        carrier, relay, target, first, second = ports
        pair = [direction, transport, carrier, f'{relay}={target}/{proto}',
                secrets.token_hex(32), m.certificate(folder)]
        nodes = {}
        for listener, api in [(True, first), (False, second)]:
            cfg = m.make_config(folder, pair, '127.0.0.1', '127.0.0.1', api, listener)
            nodes[cfg['mode']] = cfg
            if listener:
                cfg['listen_addr'] = f'127.0.0.1:{carrier}'
            cfg['relay_host'] = '127.0.0.1'
            path = folder/cfg['mode']
            path.write_text(m.json.dumps(cfg))
            proc = subprocess.Popen([sys.argv[1], '-c', path])
            stack.callback(proc.wait)
            stack.callback(proc.terminate)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError('core exited')
                try:
                    m.request(cfg, 'health')
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError('API unavailable')
        m.check(nodes['iran'])
        for udp in (False, True):
            if proto not in ('both', 'udp' if udp else 'tcp'):
                continue
            kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
            with socket.socket(type=kind) as s, socket.socket(type=kind) as client:
                s.bind(('127.0.0.1', target))
                if not udp:
                    s.listen()
                threading.Thread(target=echo, args=(s, udp), daemon=True).start()
                client.settimeout(6)
                client.connect(('127.0.0.1', relay))
                msg = os.urandom(64)
                client.sendall(msg)
                got = client.recv(1024) if udp else client.makefile('rb').read(64)
                if got != msg:
                    raise RuntimeError('echo mismatch')
        print('PASS', direction, transport, proto, flush=True)


for spec in ['0', '65536', '22=0', '80,80/both', '8445', '12/foo']:
    try:
        m.mappings(spec, 8445)
    except ValueError:
        continue
    raise RuntimeError(spec)
for direction in ('reverse', 'direct'):
    for transport in ('tlsnomux', 'wssnomux'):
        run(direction, transport, 'both')
run('reverse', 'tlsnomux', 'udp')
