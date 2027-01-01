"""Run both quick setup paths in temporary directories without real SSH or systemd."""
import base64
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import manage as m


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Setup(unittest.TestCase):
    def test_quick(self):
        for role in ('1', '2'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                folder = Path(tmp)
                archive = folder/'package.tar.gz'
                archive.write_bytes(base64.b64decode(Path('zlmk.sh').read_text().split("<<'ZLMK_SOURCE'\n")[1].split('\nZLMK_SOURCE')[0]))
                with tarfile.open(archive) as package:
                    self.assertEqual(package.extractfile('manage.py').read(), Path('manage.py').read_bytes())
                    for name in ('core-amd64', m.NAME):
                        (folder/name).write_bytes(package.extractfile(name).read())
                def paths(node):
                    return patch.multiple(m, ROOT=folder/(node+'-config'), CLI=folder/(node+'-cli'),
                                          BIN=folder/(node+'-bin'), UNIT=folder/(node+'-unit'), SRC=folder)

                configs = {}
                def system(*args):
                    if args[0] != 'enable':
                        return
                    path = m.ROOT/'config.json'
                    cfg = json.loads(path.read_text())
                    self.assertEqual(path.stat().st_mode & 0o777, 0o640)
                    if 'cert_file' in cfg:
                        self.assertEqual(cfg['cert_file'], str(m.ROOT/'server.crt'))
                    cfg['relay_host'] = '127.0.0.1'
                    for key in ('listen_addr','remote_addr'):
                        if key in cfg:
                            cfg[key] = '127.0.0.1:' + cfg[key].split(':')[-1]
                    path.write_text(json.dumps(cfg))
                    configs[cfg['mode']] = cfg
                    proc = subprocess.Popen([m.BIN, '-c', path])
                    stack.callback(proc.wait)
                    stack.callback(proc.terminate)

                run = subprocess.run
                def ssh(args, **kw):
                    if args[0] != 'ssh':
                        return run(args, **kw)
                    self.assertEqual(args[-2], 'root@192.0.2.2')
                    with tarfile.open(fileobj=kw['stdin']) as bundle:
                        self.assertEqual(bundle.getnames(), ['pair.json', 'package.tar.gz'])
                        (folder/'pair.json').write_bytes(bundle.extractfile('pair.json').read())
                        self.assertEqual(bundle.extractfile('package.tar.gz').read(), archive.read_bytes())
                    with paths('remote'), patch.dict(os.environ, SSH_CONNECTION='192.0.2.1 55555 192.0.2.2 22'):
                        m.install(folder/'core-amd64', remote=True)

                with paths('local'), patch.object(m,'service_gid',return_value=os.getgid()), patch.object(m,'system',system), patch.object(subprocess,'run',ssh), \
                     patch.dict(os.environ, ZLMK_CARRIER=str(free_port()), ZLMK_PORTS=f'{free_port()}=36056/both'), \
                     patch('builtins.input',side_effect=[role,'192.0.2.2']) as prompt:
                    m.install(folder/'core-amd64')
                    self.assertEqual(prompt.call_count, 2)
                    self.assertEqual(configs['foreign']['allowed_ports'], [36056])
                    self.assertIn('round_trip_ms', m.request(configs['iran'], 'test'))


if __name__ == '__main__':
    unittest.main()
