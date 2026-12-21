#!/usr/bin/env python3
"""Nonprivileged guards. All subprocesses use fake privileged commands."""
import os
from pathlib import Path
import subprocess
import tempfile
import errno
import importlib.util
import json
import sys
import textwrap
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/verify-firewall-linux.sh'


class Guards(unittest.TestCase):
    def run_guard(self, *args, platform='Linux', uid='0'):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            log = path / 'calls'
            for name, body in {
                'uname': f'echo {platform}',
                'id': f'echo {uid}',
                'ip': 'echo ip "$@" >> "$CALLS"; exit 99',
                'nft': 'echo nft "$@" >> "$CALLS"; exit 99',
                'sudo': 'echo sudo "$@" >> "$CALLS"; exit 99',
            }.items():
                command = path / name
                command.write_text('#!/bin/sh\n' + body + '\n')
                command.chmod(0o755)
            env = {**os.environ, 'PATH': f'{path}:/usr/bin:/bin', 'CALLS': str(log)}
            result = subprocess.run(['bash', str(SCRIPT), *args], env=env,
                                    capture_output=True, text=True)
            self.assertFalse(log.exists(), 'guard executed privileged command')
            return result

    def test_missing_consent(self):
        result = self.run_guard()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('consent', result.stderr)

    def test_unknown_argument(self):
        result = self.run_guard('--run', '--surprise')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Unknown', result.stderr)

    def test_macos_rejected_even_with_consent(self):
        result = self.run_guard('--run', platform='Darwin')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Linux', result.stderr)

    def test_nonroot_rejected(self):
        result = self.run_guard('--run', uid='501')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('root', result.stderr)

    def test_missing_renderer_rejected(self):
        result = self.run_guard('--run')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('renderer', result.stderr)

    def test_help_is_nonprivileged(self):
        self.assertEqual(self.run_guard('--help').returncode, 0)

    def test_fixture_refuses_without_consent(self):
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/firewall-fixture.py')],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Refusing live fixture', result.stderr)

    def test_matrix_covers_transport_policy(self):
        spec = importlib.util.spec_from_file_location('fixture', ROOT / 'scripts/firewall-fixture.py')
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        cases = list(fixture.cases(True))
        self.assertEqual(len(cases), 80)
        for protocol in ('tcp', 'udp'):
            self.assertIn(('1.1.1.1', 443, protocol, True), cases)
            self.assertIn(('2606:4700:4700::1111', 853, protocol, True), cases)
            self.assertIn(('10.203.0.2', 53, protocol, False), cases)
            self.assertIn(('::1', 853, protocol, False), cases)
            self.assertIn(('203.0.113.80', 443, protocol, False), cases)
            self.assertIn(('2001:db8::80', 18080, protocol, False), cases)
        self.assertTrue(all(':' not in case[0] for case in fixture.cases(False)))

    def test_exchange_distinguishes_reject_from_infrastructure_failure(self):
        spec = importlib.util.spec_from_file_location('fixture', ROOT / 'scripts/firewall-fixture.py')
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        for error, rejected in [(ConnectionRefusedError(errno.ECONNREFUSED, 'refused'), True),
                                (TimeoutError('timeout'), False),
                                (OSError(errno.ENETUNREACH, 'no route'), False)]:
            with self.subTest(error=error), patch.object(fixture.socket, 'socket') as factory:
                sock = factory.return_value.__enter__.return_value
                sock.connect.side_effect = error
                if rejected:
                    self.assertFalse(fixture.exchange('1.1.1.1', 53, 'udp'))
                else:
                    with self.assertRaises(OSError):
                        fixture.exchange('1.1.1.1', 53, 'udp')

    def test_tcp_echo_can_arrive_in_multiple_reads(self):
        spec = importlib.util.spec_from_file_location('fixture', ROOT / 'scripts/firewall-fixture.py')
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        with patch.object(fixture.socket, 'socket') as factory:
            sock = factory.return_value.__enter__.return_value
            sock.recv.side_effect = [fixture.PAYLOAD[:4], fixture.PAYLOAD[4:]]
            self.assertTrue(fixture.exchange('1.1.1.1', 18080, 'tcp'))

    def test_shell_syntax(self):
        subprocess.run(['bash', '-n', str(SCRIPT)], check=True)


class Cleanup(unittest.TestCase):
    def exercise(self, failure):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            log = path / 'calls.jsonl'
            commands = {
                'uname': '#!/bin/sh\necho Linux\n',
                'id': '#!/bin/sh\necho 0\n',
                'nft': '#!/bin/sh\nexit 98\n',
                'renderer': '#!/bin/sh\necho "mock renderer rules"\n',
                'ip': f'#!{sys.executable}\n' + textwrap.dedent('''\
                    import json, os, pathlib, signal, sys
                    args = sys.argv[1:]
                    log = pathlib.Path(os.environ['CALLS'])
                    previous = log.read_text().splitlines() if log.exists() else []
                    with log.open('a') as stream:
                        stream.write(json.dumps(args) + '\\n')
                    failure = os.environ['FAILURE']
                    if args[:2] == ['netns', 'add']:
                        count = sum(json.loads(line)[:2] == ['netns', 'add'] for line in previous)
                        if failure == 'term-add' and count == 1:
                            os.kill(os.getppid(), signal.SIGTERM)
                        if failure == 'collision' and count == 1:
                            sys.exit(91)
                    if 'link' in args and 'add' in args:
                        if failure == 'link':
                            sys.exit(92)
                        if failure == 'term':
                            os.kill(os.getppid(), signal.SIGTERM)
                    if '--check' in args and failure == 'check':
                        sys.exit(93)
                    if 'nft' in args and '--file' in args and '--check' not in args and failure == 'apply':
                        sys.exit(94)
                    if 'matrix' in args and failure == 'probe':
                        sys.exit(95)
                    if 'serve' in args:
                        pathlib.Path(args[args.index('serve') + 1]).touch()
                    if args[:2] == ['netns', 'delete'] and failure == 'cleanup':
                        sys.exit(96)
                    '''),
            }
            for name, content in commands.items():
                command = path / name
                command.write_text(content)
                command.chmod(0o755)
            env = {**os.environ, 'PATH': f'{path}:/usr/bin:/bin',
                   'CALLS': str(log), 'FAILURE': failure, 'TMPDIR': str(path)}
            result = subprocess.run(['bash', str(SCRIPT), '--run', '--renderer',
                                     str(path / 'renderer')], env=env, capture_output=True, text=True)
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            adds = [call[2] for call in calls if call[:2] == ['netns', 'add']]
            deletes = [call[2] for call in calls if call[:2] == ['netns', 'delete']]
            self.assertEqual(deletes, adds[:1] if failure == 'collision' else adds)
            self.assertFalse(list(path.glob('fuckads-firewall.*')), result.stderr)
            for call in calls:
                if 'nft' in call:
                    self.assertEqual(call[:2], ['netns', 'exec'])
                    self.assertEqual(call[2], adds[0])
                if 'link' in call:
                    self.assertEqual(call[0], '-n')
                    self.assertIn(call[1], adds)
                    if 'add' in call:
                        self.assertEqual(call[1], adds[0])
                self.assertNotIn('-all', call)
            if failure:
                self.assertNotEqual(result.returncode, 0, result.stdout)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('removal recovery', result.stdout)
                phases = [call[call.index('matrix') + 1] for call in calls if 'matrix' in call]
                self.assertEqual(phases, ['baseline', 'enforced', 'enforced', 'restored'])

    def test_mock_success_scopes_every_nft_command(self):
        self.exercise('')

    def test_owned_resource_cleanup_on_failures_and_signal(self):
        for failure in ('collision', 'link', 'term', 'term-add', 'check', 'apply', 'probe', 'cleanup'):
            with self.subTest(failure=failure):
                self.exercise(failure)


if __name__ == '__main__':
    unittest.main()
