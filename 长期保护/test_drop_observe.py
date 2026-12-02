"""The decode integration check reads a synthetic pcapng stream; no traffic is generated."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest import mock

spec=importlib.util.spec_from_file_location('drop_observe',Path(__file__).with_name('drop_observe.py'))
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def pcapng():
    pack=lambda fmt,*args: struct.pack('<'+fmt,*args)
    def pad(data):
        return data + b'\0'*(-len(data)%4)
    def option(code,data):
        return pack('HH',code,len(data))+pad(data)
    def block(kind,data):
        total=12+len(data)
        return pack('II',kind,total)+data+pack('I',total)
    dns=struct.pack('!6H',9742,256,1,0,0,0)+b'\x04node\x07invalid\x00\x00\x01\x00\x01'
    udp=struct.pack('!4H',50300,53,8+len(dns),0)+dns
    packet=struct.pack('!BBHHHBBH4s4s',69,0,20+len(udp),123,0,1,17,0,b'\xc0\x00\x02\x02',b'\xc0\x00\x02\x35')+udp
    section=block(0x0a0d0d0a,pack('IHHq',0x1a2b3c4d,1,0,-1))
    interface=block(1,pack('HHI',101,0,640)+option(2,b'en0')+option(0,b''))
    epb=block(6,pack('IIIII',0,0,1000000,len(packet),len(packet))+pad(packet)+option(2,pack('I',2))+option(0x8007,pack('I',0x0209000a))+option(0,b''))
    return section+interface+epb


class DropTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform=='darwin','Darwin metadata decoder')
    def test_native_offline_decoder_uses_drop_metadata(self):
        r=subprocess.run([sys.executable,'-I','-B',str(Path(module.__file__)),'--decode'],input=pcapng(),capture_output=True,timeout=3)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout),[['wifi','out','drop-0209000a'],'node.invalid'])

    def test_only_classified_node_not_parent_or_subdomain(self):
        o=module.DropObserver('node.invalid',None)
        key=('wifi','out','DROP_REASON_PF_DROP')
        for label in ('before','after'):
            o.controls[label]=dict(verified=True,signature=key)
        o.mark_fault()
        for name in ('bad.node.invalid','node.invalid','node.invalid.attacker'):
            o.observe((key, name))
        o.closed=True
        o.loss=0
        s=o.snapshot()
        self.assertEqual(s['classification'],'node-name-drop-observed')
        self.assertEqual(s['classified']['fault'],dict(node=1,other=2,undecoded=0))
        self.assertNotIn('node.invalid',json.dumps(s))

    def test_no_positive_verdict_when_control_or_counters_fail(self):
        o=module.DropObserver('node.invalid',mock.Mock())
        o.token='a'
        o.window.runtime.return_value={'runtime_token':'a'}
        o.window.counters.return_value={'guard_hits':2}
        def see(name):
            o.observe((('wifi','out','DROP_REASON_PF_DROP'), name))
        with mock.patch.object(module,'send_control',side_effect=see):
            self.assertFalse(o.control('before'))
        with self.assertRaises(RuntimeError):
            o.mark_fault()
        self.assertEqual(o.snapshot()['classification'],'insufficient-evidence')

    def test_changed_guard_prevents_control(self):
        o=module.DropObserver('node.invalid',mock.Mock())
        o.token='a'
        o.window.runtime.return_value={'runtime_token':'b'}
        o.window.counters.return_value={'guard_hits':0}
        with mock.patch.object(module,'send_control') as send, self.assertRaises(RuntimeError):
            o.control('before')
        send.assert_not_called()

    def test_metadata_absent_never_counts(self):
        self.assertEqual(list(module.read_drops(io.BytesIO(pcapng().replace(b'\x07\x80\x04\x00',b'\x00\x80\x04\x00')))),[])

if __name__=='__main__':
    unittest.main()
