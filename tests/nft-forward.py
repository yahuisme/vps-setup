#!/usr/bin/env python3
"""Exercise the reviewed script in disconnected IPv4 namespaces (root, unshare --net)."""
import fcntl
import os
from pathlib import Path
import re
import select
import shlex
import socket
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).resolve().parents[1] / 'nft-forward.sh'
TABLE = 'vps_setup_forward'
UNIT = 'vps-setup-nft-forward.service'
RELAY = '192.0.2.10'
BACKEND = '198.51.100.20'


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, timeout=10, **kwargs)


def checked(*args, **kwargs):
    result = run(*args, **kwargs)
    assert result.returncode == 0, (args, result.returncode, result.stdout, result.stderr)
    return result.stdout


def replace_exact(code, old, new):
    assert code.count(old) == 1, old
    return code.replace(old, new)


# These helpers run only in the synthetic client and backend namespaces.
ECHO = '''
import selectors, socket, sys
sel = selectors.DefaultSelector()
for port in (41001, 41002):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(socket.AF_INET, kind)
        s.bind((sys.argv[1], port))
        if kind == socket.SOCK_STREAM: s.listen()
        sel.register(s, selectors.EVENT_READ)
print('ready', flush=True)
while True:
    for key, _ in sel.select():
        s = key.fileobj
        if s.type == socket.SOCK_STREAM:
            with s.accept()[0] as c:
                c.sendall(f'{s.getsockname()[1]} {c.getpeername()[0]}'.encode())
        else:
            _, peer = s.recvfrom(64)
            s.sendto(f'{s.getsockname()[1]} {peer[0]}'.encode(), peer)
'''
PROBE = '''
import socket, sys
kind, ip, port, source = sys.argv[1:]
target = ip, int(port)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM) as s:
    s.settimeout(0.5)
    if source: s.bind((source, 0))
    s.connect(target)
    if kind == 'udp': s.send(b'check')
    print(s.recv(64).decode())
'''


def in_ns(worker, *args):
    return ('nsenter', '-t', str(worker.pid), '-n', '--', *args)


def start(workers, *args):
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    workers.append(proc)
    assert proc.stdout is not None and select.select([proc.stdout], [], [], 3)[0], args
    assert proc.stdout.readline() == 'ready\n', args
    return proc


def fixture(tmp):
    code = SCRIPT.read_text()
    script = tmp / SCRIPT.name
    rules = tmp / 'rules.nft'
    unit = tmp / UNIT
    for old, new in (
        ('RULES=/etc/vps-setup-nft-forward.nft', f'RULES={shlex.quote(str(rules))}'),
        ('UNIT_PATH=/etc/systemd/system/$UNIT', f'UNIT_PATH={shlex.quote(str(unit))}'),
        ('LOCK=/run/vps-setup-nft-forward.lock', f'LOCK={shlex.quote(str(tmp / "lock"))}'),
        ('[[ -d /run/systemd/system ]]', '[[ -d $TEST_ROOT ]]'),
    ):
        code = replace_exact(code, old, new)
    assert not re.search(r'(?:/etc/|/run/)', code)
    script.write_text(code)
    # Only real nft and sysctl calls in the isolated network namespace.
    mock = tmp / 'mocks'
    mock.write_text('''
    flock() {
        if [[ ${NONBLOCKING_LOCK:-} == yes ]]; then
            command flock -n "$@"
        else
            command flock "$@"
        fi
    }
    ss() {
        if [[ ${EXTRA_SS_TEXT:-} == yes ]]; then
            local output line
            output=$(command ss "$@") || return
            while IFS= read -r line; do
                if [[ -n $line ]]; then
                    printf '%s cgroup:/fixture v6only:1 metadata\\n' "$line"
                fi
            done <<< "$output"
        else
            command ss "$@"
        fi
    }
    systemctl() {
        printf '%s\\n' "$*" >> "$TEST_ROOT/service.log"
        case "$*" in
            'is-enabled vps-setup-nft-forward.service')
                if [[ -e $TEST_ROOT/enabled ]]; then echo enabled; else echo disabled; return 1; fi ;;
            'enable vps-setup-nft-forward.service') touch "$TEST_ROOT/enabled" ;;
            *) return 99 ;;
        esac
    }
    nft() {
        if [[ ${FAIL_LOAD:-} == yes && $1 == -f ]]; then
            printf 'injected nft load failure\\n' >&2
            return 1
        fi
        if [[ ${FAIL_LIST:-} == yes && $* == 'list tables' ]]; then
            return 1
        fi
        command nft "$@"
    }
    sysctl() {
        if [[ ${FAIL_ENABLE:-} == yes && $1 == -w ]]; then
            printf 'injected sysctl write failure\\n' >&2
            return 1
        fi
        command sysctl "$@"
    }
    ''')
    env = os.environ | {'BASH_ENV': str(mock), 'TEST_ROOT': str(tmp)}
    return script, rules, unit, env


def exercise(tmp, workers):
    script, rules, unit, env = fixture(tmp)

    def cli(*args, error=None, fault=False, sysctl_fault=False, list_fault=False,
            nonblocking_lock=False, extra_ss_text=False):
        result = run('bash', str(script), *args, env=env | {
            'FAIL_LOAD': 'yes' if fault else 'no', 'FAIL_ENABLE': 'yes' if sysctl_fault else 'no',
            'FAIL_LIST': 'yes' if list_fault else 'no',
            'NONBLOCKING_LOCK': 'yes' if nonblocking_lock else 'no',
            'EXTRA_SS_TEXT': 'yes' if extra_ss_text else 'no',
        })
        if error:
            assert result.returncode == 1 and error in result.stderr, result
        else:
            assert result.returncode == 0, result
        return result.stdout, result.stderr

    def probe(proto, port, expected=None, *, dest=RELAY, source='', worker=None):
        cmd = (sys.executable, '-c', PROBE, proto, dest, str(port), source)
        result = run(*(in_ns(worker, *cmd) if worker else cmd))
        if expected is None:
            assert result.returncode != 0 and re.search(r'ConnectionRefusedError|TimeoutError', result.stderr), result
        else:
            assert result.returncode == 0 and result.stdout.strip() == expected, result

    version, error = cli('--version')
    assert re.fullmatch(r'v\d{2}\.\d{2}\.\d{2}\n', version) and not error
    assert f'# 版本: {version}' in SCRIPT.read_text()
    assert f'## nftables IPv4 端口转发\n\n版本：`{version.strip()}`\n' in (SCRIPT.parent / 'README.md').read_text()
    help_text, _ = cli('--help')
    assert '用法' in help_text and version.strip() in help_text
    cli('--version', 'extra', error='用法见 --help')
    cli('add', RELAY, '00001', BACKEND, '41001', error='入口端口')
    cli('add', RELAY, '65536', BACKEND, '41001', error='入口端口')
    cli('add', RELAY, '40001', '198.51.100.20;#', '41001', error='目标地址')
    cli('add', RELAY, '40001', BACKEND, '41001', 'sctp', error='协议须为')
    assert '没有保存' in cli('list')[0] and not rules.exists() and not unit.exists()

    client, backend = [start(workers, 'unshare', '--net', 'sh', '-c', 'echo ready; exec sleep infinity') for _ in range(2)]
    for link, peer, worker, relay_ip, peer_ip in (
        ('rt-client', 'client', client, RELAY, '192.0.2.2'),
        ('rt-backend', 'backend', backend, '198.51.100.1', BACKEND),
    ):
        checked('ip', 'link', 'add', link, 'type', 'veth', 'peer', 'name', peer, 'netns', str(worker.pid))
        checked('ip', 'addr', 'add', relay_ip + '/24', 'dev', link)
        checked('ip', 'link', 'set', link, 'up')
        for args in (('addr', 'add', peer_ip + '/24', 'dev', peer), ('link', 'set', peer, 'up'),
                     ('route', 'add', 'default', 'via', relay_ip)):
            checked(*in_ns(worker, 'ip', *args))
    start(workers, *in_ns(backend, sys.executable, '-c', ECHO, BACKEND))
    checked('sysctl', '-w', 'net.ipv4.ip_forward=0')
    checked('nft', 'add', 'table', 'inet', 'keep_me')
    add = ('add', RELAY, '40001', BACKEND, '41001')
    cli('add', '192.0.2.99', '40001', BACKEND, '41001', error='未配置在本机')
    with socket.socket() as listener:
        listener.bind((RELAY, 40001))
        listener.listen()
        cli(*add, error='已有本机监听')
    checked('nft', 'add', 'table', 'ip', TABLE)
    cli(*add, error='已有同名表')
    checked('nft', 'delete', 'table', 'ip', TABLE)

    keys = ('net.ipv4.conf.rt-client.forwarding', 'net.ipv4.conf.all.accept_redirects')
    checked('sysctl', '-w', f'{keys[0]}=1', f'{keys[1]}=0')
    old_network_state = checked('sysctl', '-n', 'net.ipv4.ip_forward', *keys)
    _, err = cli(*add, error='加载规则失败', fault=True)
    assert 'injected nft load failure' in err and not rules.exists()
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward', *keys) == old_network_state
    assert checked('nft', 'list', 'tables').strip() == 'table inet keep_me'
    _, err = cli(*add, error='规则已加载并保存', sysctl_fault=True)
    assert 'injected sysctl write failure' in err and rules.exists()
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward', *keys) == old_network_state
    checked('nft', 'list', 'table', 'ip', TABLE)
    cli(*add)
    assert rules.stat().st_mode & 0o777 == 0o600
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward').strip() == '1'
    checked('systemd-analyze', 'verify', '--man=no', str(unit))
    saved_entry = f'{RELAY}:40001 -> {BACKEND}:41001 (both)'
    assert cli('list') == (saved_entry + '\n', '')
    output, error = cli('list', list_fault=True)
    assert saved_entry in output and '无法查询' in error and 'systemctl start' not in error

    # Readers may share the lock, but must not inspect a writer's intermediate state.
    with (tmp / 'lock').open() as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        assert cli('list', nonblocking_lock=True) == (saved_entry + '\n', '')
        fcntl.flock(lock, fcntl.LOCK_EX)
        assert cli('list', error='无法锁定规则配置', nonblocking_lock=True)[0] == ''
    assert cli('list') == (saved_entry + '\n', '')

    other = '192.0.2.11'
    checked('ip', '-4', 'addr', 'add', other + '/32', 'dev', 'rt-client')
    for protocol, kind, diagnostic in (
        ('tcp', socket.SOCK_STREAM, '已有本机监听'),
        ('udp', socket.SOCK_DGRAM, '已被本机使用'),
    ):
        for address, v6only, conflicts in (
            (RELAY, None, True), (other, None, False), ('0.0.0.0', None, True),
            ('::', 0, True), ('::', 1, False),
            (f'::ffff:{RELAY}', 0, True), (f'::ffff:{other}', 0, False),
            ('::ffff:0.0.0.0', 0, True),
        ):
            with socket.socket(socket.AF_INET if v6only is None else socket.AF_INET6, kind) as listener:
                if v6only is not None:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
                listener.bind((address, 39001))
                if protocol == 'tcp':
                    listener.listen()
                port = '39001'
                args = ('add', RELAY, port, BACKEND, '41001', protocol)
                if conflicts:
                    cli(*args, error=diagnostic)
                    cli(*args, error=diagnostic, extra_ss_text=True)
                else:
                    cli(*args)
                    cli('remove', RELAY, port)
    assert cli('list') == (saved_entry + '\n', '')
    cli('add', RELAY, '40002', BACKEND, '41002', 'udp')
    before = rules.read_bytes()
    cli('add', RELAY, '40001', BACKEND, '41002', 'tcp', error='加载规则失败', fault=True)
    assert rules.read_bytes() == before
    for proto in ('tcp', 'udp'):
        probe(proto, 40001, '41001 198.51.100.1', worker=client)
        probe(proto, 41001, '41001 192.0.2.2', dest=BACKEND, worker=client)
        probe(proto, 41001, f'41001 {RELAY}', dest=BACKEND, source=RELAY)
        probe(proto, 40003, worker=client)
    probe('tcp', 40002, worker=client)
    probe('udp', 40002, '41002 198.51.100.1', worker=client)

    # Repeating an existing mapping must not reorder rules or reset live counters.
    inode = rules.stat().st_ino
    counters = checked('nft', 'list', 'table', 'ip', TABLE)
    assert re.search(r'counter packets [1-9]', counters)
    cli(*add)
    assert rules.stat().st_ino == inode and rules.read_bytes() == before
    assert checked('nft', 'list', 'table', 'ip', TABLE) == counters
    checked('nft', 'flush', 'chain', 'ip', TABLE, 'postrouting')
    cli(*add)
    assert cli('list')[1] == ''

    cli('add', RELAY, '40001', BACKEND, '41002', 'tcp')
    cli('add', RELAY, '40001', BACKEND, '41002', 'tcp')
    probe('tcp', 40001, '41002 198.51.100.1', worker=client)
    probe('udp', 40001, worker=client)
    boot_cmd, = (line.removeprefix('ExecStart=:') for line in unit.read_text().splitlines()
                 if line.startswith('ExecStart=:'))
    # Simulate an external firewall reload, then replay the actual ExecStart payload.
    firewall = tmp / 'firewall.nft'
    firewall.write_text('flush ruleset\nadd table inet keep_me\n')
    # Same rule counts do not guarantee the saved targets, scope or chain setup.
    saved = rules.read_text()
    drift = tmp / 'drift.nft'
    for old, new in (
        (f'dnat to {BACKEND}:41002', f'dnat to {BACKEND}:41001'),
        (f'ct original ip daddr {RELAY}', 'ct original ip daddr 192.0.2.11'),
        ('fib daddr type != local return', 'fib daddr type != local drop'),
        ('priority srcnat; policy accept;', 'priority srcnat + 1; policy accept;'),
    ):
        assert old in saved
        drift.write_text(saved.replace(old, new, 1))
        checked('nft', '-f', str(drift))
        output, error = cli('list')
        assert len(output.splitlines()) == 2 and '规则不完整' in error, (old, output, error)
        assert rules.read_text() == saved
    checked('nft', '-f', str(rules))
    assert cli('list')[1] == ''
    checked('nft', 'flush', 'chain', 'ip', TABLE, 'postrouting')
    assert '规则不完整' in cli('list')[1]
    checked('nft', 'flush', 'table', 'ip', TABLE)
    assert '规则不完整' in cli('list')[1]
    checked('nft', '-f', str(firewall))
    assert checked('nft', 'list', 'tables').strip() == 'table inet keep_me'
    output, error = cli('list')
    assert f'{RELAY}:40002 -> {BACKEND}:41002 (udp)' in output
    assert '未加载' in error and f'systemctl start {UNIT}' in error
    checked('sysctl', '-w', 'net.ipv4.ip_forward=0')
    saved = rules.read_bytes()
    rules.write_bytes(saved + b'delete table ip absent_fixture\n')
    result = run(*shlex.split(boot_cmd))
    assert result.returncode != 0 and 'absent_fixture' in result.stderr, result
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward').strip() == '0'
    assert checked('nft', 'list', 'tables').strip() == 'table inet keep_me'
    rules.write_bytes(saved)
    checked(*shlex.split(boot_cmd))
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward').strip() == '1'
    assert cli('list')[1] == ''
    assert set(checked('nft', 'list', 'tables').splitlines()) == {'table inet keep_me', f'table ip {TABLE}'}
    probe('udp', 40002, '41002 198.51.100.1', worker=client)
    checked('sysctl', '-w', 'net.ipv4.ip_forward=0')
    output, error = cli('list')
    assert f'{RELAY}:40002 -> {BACKEND}:41002 (udp)' in output
    assert 'IPv4 转发未启用' in error and f'systemctl start {UNIT}' in error
    cli('remove', RELAY, '40001')
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward').strip() == '0'
    checked('sysctl', '-w', 'net.ipv4.ip_forward=1')
    probe('tcp', 40001, worker=client)
    before = rules.read_bytes()
    cli('remove', RELAY, '40002', error='加载规则失败', fault=True)
    assert rules.read_bytes() == before
    probe('udp', 40002, '41002 198.51.100.1', worker=client)
    cli('remove', RELAY, '40002')
    probe('udp', 40002, worker=client)
    checked(*shlex.split(boot_cmd))
    assert not rules.exists() and checked('nft', 'list', 'tables').strip() == 'table inet keep_me'
    assert checked('sysctl', '-n', 'net.ipv4.ip_forward').strip() == '1'
    service_calls = (tmp / 'service.log').read_text().splitlines()
    assert service_calls.count(f'enable {UNIT}') == 1, service_calls
    print('PASS: TCP/UDP, NAT scope, port conflicts, list locking, reload, removal and rollback')


if __name__ == '__main__':
    # Never operate if launched directly or in a namespace with pre-existing links.
    if os.geteuid() or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise SystemExit('Run in a fresh disconnected network namespace as root.')
    if len(checked('ip', '-o', 'link', 'show').splitlines()) != 1 or checked('ip', '-o', 'link', 'show', 'dev', 'lo') == '':
        raise SystemExit('Expected only the loopback link.')
    if checked('nft', 'list', 'tables').strip():
        raise SystemExit('Expected an empty nftables ruleset.')
    if not os.environ.get('TMPDIR'):
        raise SystemExit('Set TMPDIR to a private scratch directory.')
    workers = []
    try:
        with tempfile.TemporaryDirectory(prefix='nft-forward-') as folder:
            exercise(Path(folder), workers)
    finally:
        for worker in reversed(workers):
            worker.terminate()
            worker.communicate(timeout=3)
