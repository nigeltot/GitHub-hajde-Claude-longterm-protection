"""DNS behaviour, real UDP/TCP loopback transport and hard cache expiry."""
import importlib.util
import json
from pathlib import Path
import socket
import struct
import time
from unittest import TestCase, mock

script = Path(__file__).resolve().with_name('node_dns.py')
spec = importlib.util.spec_from_file_location('node_dns',script)
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)
NAME = 'edge.example.test'
IP = '8.8.8.8'


def query(name=NAME,kind=1,edns=False):
    labels = b''.join(bytes([len(s)])+s.encode() for s in name.split('.'))
    opt = b'\0'+struct.pack('!HHIH',41,1232,0,0) if edns else b''
    return dns.DNS.pack(123,256,1,0,0,int(edns))+labels+b'\0'+struct.pack('!HH',kind,1)+opt


def fields(reply):
    ident,flags,questions,answers,_,additionals = dns.DNS.unpack_from(reply)
    return flags & 15, answers, additionals


class NodeDNSTests(TestCase):
    def test_exact_name_only(self):
        s=dns.NodeResolver(NAME,IP)
        self.assertEqual(fields(s.answer(query(NAME.upper()),'udp')),(0,1,0))
        for other in ('not.'+NAME,NAME+'.example','edge.example.tes'):
            self.assertEqual(fields(s.answer(query(other),'udp')),(5,0,0))
        self.assertEqual(fields(s.answer(query(kind=28),'udp')),(0,0,0))
        self.assertEqual(fields(s.answer(query(kind=16),'udp')),(5,0,0))
        self.assertEqual(fields(s.answer(query(edns=True),'udp')),(0,1,1))
        snap=json.dumps(s.snapshot())
        self.assertNotIn(NAME,snap)
        self.assertNotIn(IP,snap)

    def test_malformed_packets_and_unsolicited_response(self):
        s=dns.NodeResolver(NAME,IP)
        header=dns.DNS.pack(123,0,1,0,0,0)
        for invalid in (header+b'\xc0\x0c',header+b'\x05hi',query()+b'extra',query(edns=True)[:-1]):
            self.assertEqual(fields(s.answer(invalid,'udp')),(1,0,0))
        self.assertEqual(s.answer(dns.DNS.pack(123,32768,1,0,0,0),'udp'),b'')
        self.assertEqual(s.answer(b'?','udp'),b'')

    def test_retain_hard_expiry_after_restart_and_clock_rollback(self):
        with mock.patch.object(dns.time,'time',return_value=100):
            s=dns.NodeResolver(NAME,IP,observed_at=91,max_age=10,ttl=20)
            reply=s.answer(query(),'udp')
            self.assertLessEqual(struct.unpack_from('!I',reply,len(query())+6)[0],1)
        with mock.patch.object(dns.time,'time',return_value=102):
            s=dns.NodeResolver(NAME,IP,observed_at=91,max_age=10)
            self.assertEqual(fields(s.answer(query(),'udp')),(2,0,0))
        with mock.patch.object(dns.time,'time',return_value=98),mock.patch.object(
                dns.time,'monotonic',return_value=s.monotonic_end+1):
            self.assertEqual(fields(s.answer(query(),'udp')),(2,0,0))

    def test_ineligible_config(self):
        for host,ip in ((NAME,'127.0.0.1'),(NAME,'224.0.0.1'),(NAME,'192.0.2.1'),
                        ('1.1.1.1',IP),('broken..host',IP)):
            with self.assertRaises(ValueError):
                dns.NodeResolver(host,ip)
        with self.assertRaises(ValueError):
            dns.NodeResolver(NAME,IP,observed_at=time.time()+10)

    def test_loopback_udp_tcp_rebind(self):
        q=query()
        with dns.NodeResolver(NAME,IP) as s:
            port=s.port
            self.assertEqual(s.udp.getsockname(),('127.0.0.1',port))
            self.assertEqual(s.tcp.getsockname(),('127.0.0.1',port))
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
                sock.settimeout(1)
                sock.sendto(q,('127.0.0.1',port))
                reply,_=sock.recvfrom(512)
                self.assertEqual(fields(reply),(0,1,0))
                self.assertEqual(reply[-4:],socket.inet_aton(IP))
            s.mark_fault()
            with socket.create_connection(('127.0.0.1',port),timeout=1) as conn:
                conn.sendall(len(q).to_bytes(2,'big')+q)
                deadline=time.monotonic()+1
                n=int.from_bytes(dns.recv_exact(conn,2,deadline),'big')
                self.assertEqual(fields(dns.recv_exact(conn,n,deadline)),(0,1,0))
            self.assertEqual(s.snapshot()['counts'],{'before':{'udp_a_answer':1},'fault':{'tcp_a_answer':1}})
        with dns.NodeResolver(NAME,IP,port=port) as restarted:
            self.assertEqual(restarted.port,port)
