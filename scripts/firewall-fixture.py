#!/usr/bin/env python3
"""Controlled transport echoes, not real DNS/TLS/HTTPS services."""
import errno
import os
from pathlib import Path
import selectors
import socket
import sys

PORTS = (53, 853, 443, 18080)
PAYLOAD = b'fuckads-firewall-fixture-v1'
DAEMON_UID = 65533
CLIENT_UID = 65534


def cases(ipv6):
    hosts = [('127.0.0.1', 'local'), ('10.203.0.2', 'local'),
             ('1.1.1.1', 'doh'), ('203.0.113.53', 'public'),
             ('203.0.113.80', 'public')]
    if ipv6:
        hosts += [('::1', 'local'), ('fd42:fa::2', 'local'),
                  ('2606:4700:4700::1111', 'doh'),
                  ('2001:db8::53', 'public'), ('2001:db8::80', 'public')]
    for host, kind in hosts:
        for port in PORTS:
            for protocol in ('tcp', 'udp'):
                blocked = kind != 'local' and (port in (53, 853) or
                                               (kind == 'doh' and port == 443))
                yield host, port, protocol, blocked


def receive_payload(sock):
    data = b''
    while len(data) < len(PAYLOAD):
        chunk = sock.recv(len(PAYLOAD) - len(data))
        if not chunk:
            break
        data += chunk
    return data


def serve(ready, ipv6):
    selector = selectors.DefaultSelector()
    for family in ((socket.AF_INET, socket.AF_INET6) if ipv6 else (socket.AF_INET,)):
        for port in PORTS:
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock = socket.socket(family, kind)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind(('::' if family == socket.AF_INET6 else '0.0.0.0', port))
                if kind == socket.SOCK_STREAM:
                    sock.listen(16)
                sock.setblocking(False)
                selector.register(sock, selectors.EVENT_READ, kind)
    Path(ready).touch()
    while True:
        for key, _ in selector.select():
            if key.data == socket.SOCK_DGRAM:
                data, peer = key.fileobj.recvfrom(4096)
                key.fileobj.sendto(data, peer)
            else:
                connection, _ = key.fileobj.accept()
                with connection:
                    connection.settimeout(2)
                    try:
                        connection.sendall(receive_payload(connection))
                    except (TimeoutError, OSError):
                        pass


def exchange(host, port, protocol):
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    kind = socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM
    with socket.socket(family, kind) as sock:
        sock.settimeout(1)
        try:
            sock.connect((host, port))
            sock.sendall(PAYLOAD)
            data = receive_payload(sock) if protocol == 'tcp' else sock.recv(4096)
        except OSError as error:
            # Timeouts and route/address errors are infrastructure failures, not proof of reject.
            if error.errno in (errno.ECONNREFUSED, errno.EACCES, errno.EPERM):
                return False
            raise
        if data != PAYLOAD:
            raise AssertionError('fixture returned wrong payload')
        return True


def matrix(phase, ipv6):
    if phase not in ('baseline', 'enforced', 'restored'):
        raise ValueError('unknown matrix phase')
    for uid in (CLIENT_UID, DAEMON_UID):
        sys.stdout.flush()
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
                for host, port, protocol, blocked in cases(ipv6):
                    expected = not (phase == 'enforced' and uid == CLIENT_UID and blocked)
                    actual = exchange(host, port, protocol)
                    if actual != expected:
                        raise AssertionError(f'{phase} uid={uid} {protocol} {host}:{port} '
                                             f'expected reachable={expected}, got {actual}')
                    print(f'PASS {phase} uid={uid} {protocol} {host}:{port} reachable={actual}',
                          flush=True)
                os._exit(0)
            except BaseException as error:
                print(f'FAIL: {error}', file=sys.stderr, flush=True)
                os._exit(1)
        _, status = os.waitpid(pid, 0)
        if status != 0:
            raise RuntimeError(f'matrix child failed for uid {uid}')


def main():
    if (len(sys.argv) != 5 or sys.argv[1] != '--run-in-disposable-netns' or
            os.geteuid() != 0 or not Path('/proc/self/ns/net').exists() or
            os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net')):
        raise SystemExit('Refusing live fixture: explicit opt-in, root and isolated Linux netns required')
    _, _, action, value, ipv6 = sys.argv
    if action == 'serve':
        serve(value, ipv6 == '1')
    elif action == 'matrix':
        matrix(value, ipv6 == '1')
    else:
        raise SystemExit('Unknown fixture action')


if __name__ == '__main__':
    main()
