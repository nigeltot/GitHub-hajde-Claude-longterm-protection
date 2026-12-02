import errno
import ipaddress
import json
import socket
import struct
import subprocess
import sys
import time
import unittest
from unittest import mock

from route_trace import HOST, SCOPED, RouteTrace, collect_route_logs, netstat_address, parse_ipv4


def sockaddr_v4(address):
    return bytes((16, 2, 0, 0)) + socket.inet_aton(address) + bytes(8)


def rtm(kind, flags, addresses, error=0, interface=0, pid=42):
    header = bytearray(92)
    body = bytearray()
    for address in addresses.values():
        body.extend(address)
        body.extend(bytes((-len(address)) % 4))
    bits = sum(1 << slot for slot in addresses)
    struct.pack_into('=HBBH2xiiiii', header, 0, 92 + len(body), 5, kind, interface,
                     flags, bits, pid, 11, error)
    return bytes(header + body)


class RouteTraceTests(unittest.TestCase):
    @mock.patch('route_trace.subprocess.run')
    def test_log_window_counts_only_matching_events_and_hides_raw_text(self, run):
        valid = {'timestamp': '2026-12-01 00:00:00.500000+0000', 'processImagePath': '/x/MacPacketTunnel',
                 'eventMessage': 'IPv4 routes are invalid: IPv4Route Destination address is loopback (192.0.2.37)'}
        records = [valid, dict(valid, timestamp='2026-12-01 00:00:00.100000+0000'),
                   dict(valid, timestamp='2026-12-01 00:00:00.700000+0000'),
                   dict(valid, processImagePath='/x/nesessionmanager', eventMessage='failed to add an IPv4 route')]
        output = '\n'.join(json.dumps(r) for r in [*records, {'finished': 1, 'count': len(records)}])
        run.return_value = subprocess.CompletedProcess([], 0, output, '')
        report = collect_route_logs(1796083200.4, 1796083200.7)
        self.assertTrue(report['ok'])
        self.assertEqual(report['counts'], dict(loopback_ipv4_invalid=1, failed_add_ipv4_route=1))
        self.assertEqual(report['first_unix']['loopback_ipv4_invalid'], 1796083200.5)
        self.assertNotIn('192.0.2.37', json.dumps(report))

    @mock.patch('route_trace.subprocess.run')
    def test_log_error_is_distinct_from_zero_events(self, run):
        for response, expected in [(subprocess.CompletedProcess([], 1, '', 'private'), 'log-show-failed'),
                                   (subprocess.CompletedProcess([], 0, '', ''), 'incomplete-log-output')]:
            run.return_value = response
            result = collect_route_logs(100, 110)
            self.assertFalse(result['ok'])
            self.assertEqual(result['error'], expected)
            self.assertIsNone(result['counts'])
            self.assertNotIn('private', json.dumps(result))
        run.side_effect = subprocess.TimeoutExpired('log', 1)
        self.assertEqual(collect_route_logs(100, 110)['error'], 'timeout')

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS unified log')
    def test_live_read_only_log_window(self):
        end = time.time() - 2
        report = collect_route_logs(end - 3, end)
        self.assertTrue(report['ok'], report['error'])
        self.assertIsInstance(report['counts']['loopback_ipv4_invalid'], int)

    def test_failed_host_add_preserves_errno_scope_interface_and_sender(self):
        message = rtm(1, HOST | SCOPED, {0: sockaddr_v4('192.0.2.1'),
                                         1: sockaddr_v4('192.0.2.2')},
                      errno.EEXIST, 7)
        kind, dst, prefix, gateway, index, flags, pid, seq, error = parse_ipv4(message)
        self.assertEqual((kind, prefix, index, flags, pid, seq, error),
                         (1, 32, 7, HOST | SCOPED, 42, 11, errno.EEXIST))
        self.assertEqual(str(dst), '192.0.2.1')
        self.assertEqual(str(gateway), '192.0.2.2')

    def test_compact_mask_and_alignment(self):
        msg = rtm(2, 0, {0: sockaddr_v4('128.0.0.0'), 2: bytes((5, 0, 0, 0, 128)),
                         4: struct.pack('=BBH', 4, 18, 7)})
        _, dst, prefix, _, index, *_ = parse_ipv4(msg)
        self.assertEqual((str(dst), prefix, index), ('128.0.0.0', 1, 7))
        self.assertEqual(RouteTrace([]).classify(dst, prefix), 'half-default')

    def test_other_family_or_malformed(self):
        self.assertIsNone(parse_ipv4(rtm(1, 0, {0: bytes((28, 30)) + bytes(26)})))
        msg = rtm(1, HOST, {0: sockaddr_v4('127.0.0.1')})
        with self.assertRaises(ValueError):
            parse_ipv4(msg[:-1])

    def test_netstat_short_form_and_rotation_of_private_ids(self):
        self.assertEqual(netstat_address('192.0.2/24'), (ipaddress.IPv4Address('192.0.2.0'), 24))
        dst = ipaddress.IPv4Address('192.0.2.1')
        trace = RouteTrace([('TCP', str(dst), 443)])
        self.assertEqual(trace.classify(dst, 32), 'known-peer')
        self.assertEqual(trace.key(dst), trace.key(dst))
        self.assertNotEqual(trace.key(dst), RouteTrace([]).key(dst))

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin route socket')
    def test_real_read_only_controls_and_anonymous_tables(self):
        trace = RouteTrace([])
        with trace:
            trace.mark('control')
        report = trace.snapshot()
        self.assertTrue(report['health']['start_control'])
        self.assertTrue(report['health']['end_control'])
        self.assertIn('start_missing_route_esrch', report['health'])
        self.assertIn('end_missing_route_esrch', report['health'])
        self.assertTrue(all(t['ok'] and t['routes'] for t in report['tables']))
        self.assertNotRegex(json.dumps(report), r'\b\d{1,3}(?:\.\d{1,3}){3}\b')


if __name__ == '__main__':
    unittest.main()
