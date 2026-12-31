#!/usr/bin/env python3
"""Check relay diagnostics and repairs with extracted functions and mocked system calls."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


SOURCE = (Path(__file__).resolve().parents[1] / 'nft-forward.sh').read_text()


def extract(name):
    block = re.search(r'^' + name + r'\(\) (?:\{(?:[^\n]*\}|\n.*?^\})|\(\n.*?^\))', SOURCE, re.M | re.S)
    assert block is not None, name
    return block[0]


FUNCTIONS = '\n'.join(map(extract, ('has_table', 'render_table', 'normalize_table', 'table_matches', 'list_rules')))
SETUP = r'''
set -euo pipefail
TABLE=vps_setup_forward
UNIT=vps-setup-nft-forward.service
rows=()
if [[ $SAVED = yes ]]; then rows=('192.0.2.10 40001 198.51.100.10 41001 both'); fi
nft() {
    if [[ $1 == -f ]]; then echo load >> calls; return 0; fi
    if [[ "$*" = "-s list table ip $TABLE" ]]; then
        [[ $TABLE_STATE != unreadable && $TABLE_STATE != missing && $TABLE_STATE != error ]] || return 7
        printf '%s\n' "table ip $TABLE {" '    chain prerouting {' \
            '        type nat hook prerouting priority -100; policy accept;'
        if [[ $TABLE_STATE != empty ]]; then
            printf '%s\n' '        fib daddr type != local return' \
                '        ip daddr 192.0.2.10 meta l4proto { tcp, udp } th dport 40001 counter dnat to 198.51.100.10:41001'
        fi
        printf '%s\n' '    }' '' '    chain postrouting {' \
            '        type nat hook postrouting priority 100; policy accept;'
        if [[ $TABLE_STATE = present ]]; then
            echo '        meta l4proto { tcp, udp } ct status dnat ct original ip daddr 192.0.2.10 ct original proto-dst 40001 ip daddr 198.51.100.10 th dport 41001 counter masquerade'
        fi
        printf '%s\n' '    }' '}'
        return 0
    fi
    [[ "$*" = 'list tables' ]] || return 99
    echo nft >> calls
    [[ $TABLE_STATE != error ]] || return 7
    if [[ $TABLE_STATE != missing ]]; then echo "table ip $TABLE"; fi
}
sysctl() {
    if [[ $* == '-w net.ipv4.ip_forward=1' ]]; then echo enable >> calls; return 0; fi
    [[ "$*" = '-n net.ipv4.ip_forward' ]] || return 99
    echo sysctl >> calls
    if [[ $FORWARD = error ]]; then echo 1; return 7; fi
    printf '%s\n' "$FORWARD"
}
'''


class RelayListTests(unittest.TestCase):
    def check_list(self, *, saved='yes', table='present', forward='1'):
        with tempfile.TemporaryDirectory(prefix='relay-list-') as tmp:
            fixture = Path(tmp) / 'list.sh'
            fixture.write_text(FUNCTIONS + '\n' + SETUP + 'list_rules\n')
            subprocess.run(['bash', '-n', str(fixture)], check=True)
            result = subprocess.run(['bash', str(fixture)], cwd=tmp, text=True,
                                    capture_output=True, timeout=5,
                                    env={**os.environ, 'SAVED': saved, 'TABLE_STATE': table, 'FORWARD': forward})
            calls = Path(tmp) / 'calls'
            self.assertEqual(result.returncode, 0, result)
            if saved == 'yes':
                self.assertEqual(result.stdout, '192.0.2.10:40001 -> 198.51.100.10:41001 (both)\n')
            else:
                self.assertIn('没有保存的规则', result.stdout)
            return result.stderr, calls.read_text().splitlines() if calls.exists() else []

    def test_loaded_table_with_disabled_forwarding_has_recovery_hint(self):
        warning, calls = self.check_list(forward='0')
        self.assertIn('IPv4 转发未启用', warning)
        self.assertIn('systemctl start vps-setup-nft-forward.service', warning)
        self.assertEqual(calls, ['nft', 'sysctl'])

    def test_failed_or_invalid_forwarding_query_does_not_look_healthy(self):
        for state in ('error', 'unknown'):
            with self.subTest(state=state):
                warning, calls = self.check_list(forward=state)
                self.assertIn('无法确认 IPv4 转发状态', warning)
                self.assertEqual(calls, ['nft', 'sysctl'])

    def test_empty_or_partial_table_is_not_loaded(self):
        for state in ('empty', 'partial'):
            warning, calls = self.check_list(table=state)
            self.assertIn('规则不完整', warning)
            self.assertIn('systemctl start vps-setup-nft-forward.service', warning)
            self.assertNotIn('sysctl', calls)

    def test_repeat_repairs_only_drift_without_replacing_saved_rules(self):
        functions = '\n'.join(map(extract, ('die', 'rollback', 'apply_rules')))
        for state, forward, expected in (('present', '1', []), ('present', '0', ['enable']),
                                         ('partial', '0', ['load', 'enable']),
                                         ('missing', '1', ['nft', 'load']),
                                         ('unreadable', '0', ['nft']), ('error', '1', ['nft'])):
            with self.subTest(state=state, forward=forward), tempfile.TemporaryDirectory() as tmp:
                fixture = Path(tmp) / 'repeat.sh'
                fixture.write_text(FUNCTIONS + '\n' + functions + '\n' + SETUP + r"""
RULES=$PWD/saved
stage=$PWD
unchanged=1
render_table > saved
cp saved next
ln saved original
apply_rules add
[[ saved -ef original ]]
""")
                subprocess.run(['bash', '-n', str(fixture)], check=True)
                result = subprocess.run(['bash', str(fixture)], cwd=tmp, text=True, capture_output=True,
                                        timeout=5, env={**os.environ, 'SAVED': 'yes',
                                                        'TABLE_STATE': state, 'FORWARD': forward})
                self.assertEqual((Path(tmp) / 'calls').read_text().splitlines(), ['sysctl', *expected])
                if state in ('unreadable', 'error'):
                    self.assertEqual(result.returncode, 1, result)
                    self.assertIn('无法查询', result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result)

    def test_enable_requires_confirmed_persistent_state(self):
        for mode in ('enabled', 'disabled', 'partial', 'stale'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                fixture = Path(tmp) / 'unit.sh'
                fixture.write_text(extract('die') + '\n' + extract('ensure_unit') + r"""
set -euo pipefail
stage=$PWD UNIT=mock.service UNIT_PATH=$PWD/$UNIT RULES=$PWD/rules LOCK=$PWD/lock
systemctl() {
    case $1 in
        is-enabled)
            if [[ $MODE == partial ]]; then echo enabled; return 1; fi
            if [[ $MODE == enabled || -e enabled ]]; then echo enabled; return; fi
            echo disabled; return 1 ;;
        enable) echo enable >> calls; if [[ $MODE == disabled ]]; then touch enabled; fi ;;
        *) return 99 ;;
    esac
}
ensure_unit
""")
                subprocess.run(['bash', '-n', str(fixture)], check=True)
                result = subprocess.run(['bash', str(fixture)], cwd=tmp, text=True, capture_output=True,
                                        timeout=5, env={**os.environ, 'MODE': mode})
                self.assertEqual(result.returncode, int(mode in ('partial', 'stale')), result)
                self.assertEqual((Path(tmp) / 'calls').exists(), mode in ('disabled', 'stale'))

    def test_controls(self):
        self.assertEqual(self.check_list(saved='no'), ('', []))
        for table, message in (('missing', '未加载'), ('error', '无法查询内核转发规则'),
                               ('unreadable', '无法查询内核转发规则')):
            warning, calls = self.check_list(table=table)
            self.assertIn(message, warning)
            self.assertEqual(calls, ['nft'])
        self.assertEqual(self.check_list(), ('', ['nft', 'sysctl']))


if __name__ == '__main__':
    unittest.main()
