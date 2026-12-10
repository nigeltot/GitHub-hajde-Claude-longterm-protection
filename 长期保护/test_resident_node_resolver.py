"""Isolated user-level fixtures. No real node, TLS site or system setting is accessed."""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

spec=importlib.util.spec_from_file_location('resident',Path(__file__).with_name('resident_node_resolver.py'))
r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
HOST='test-node.example'
IP='8.8.8.8'
FP='a'*64
BIND='c'*64
SERVICE='a'*64
HOTSPOT='d'*64
PORT=28743
GEN='1'*24
# Synthetic boot IDs. No actual machine identifier is needed by these tests.
BOOT='00000000-0000-4000-8000-000000000001'


def peer(value=IP,source='en0-original-source'):
    return value,frozenset([(source,value,PORT)])


def query(name=HOST,kind=1):
    wire=b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))
    return r.dns.DNS.pack(4404,256,1,0,0,0)+wire+b'\0'+r.dns.struct.pack('!HH',kind,1)


def rcode(reply):
    return r.dns.DNS.unpack_from(reply)[1]&15


class ResidentTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name).resolve()
        self.identity=self.enter(patch.object(r,'identity',return_value=(HOST,FP,PORT)))
        self.binding=self.enter(patch.object(r,'runtime_path',return_value=(SERVICE,BIND)))
        self.enter(patch.object(r,'boot_id',return_value=BOOT))
        self.proof=dict(host=HOST,fingerprint=FP,ip=IP,outer_port=PORT,binding=BIND,observed_at=time.time()-10,
                        observed_mono=r.boot_seconds()-10,boot=BOOT,generation=GEN)

    def enter(self,p):
        result=p.start()
        self.addCleanup(p.stop)
        return result

    def save(self,port=0,**kwargs):
        r.write_json(self.path/'cache.json',dict(port=port,proof=self.proof,last_wall=self.proof['observed_at'],**kwargs))

    def test_exact_name_count_identity_and_recovery(self):
        self.save()
        worker=r.Resident(self.path,0)
        self.assertEqual(rcode(worker.answer(query(),'udp')),0)
        self.assertEqual(rcode(worker.answer(query(kind=28),'tcp')),0)
        self.binding.return_value=(SERVICE,'b'*64)
        self.assertEqual(rcode(worker.answer(query(),'udp')),2)
        self.assertEqual(rcode(worker.answer(query('other.example'),'udp')),5)
        self.assertEqual(worker.counts['udp_a_answer'],1)
        self.assertEqual(worker.counts['tcp_aaaa_nodata'],1)
        self.assertEqual(worker.counts['udp_unavailable'],1)
        self.assertEqual(worker.counts['udp_refused_other'],1)

    def test_lost_enrollment_refuses_and_never_autoenrolls(self):
        server=r.Resident(self.path,0)
        self.assertFalse(server.record()['ready'])
        self.assertEqual(rcode(server.answer(query(),'udp')),2)
        with patch.object(r,'verified') as verify:
            server.refresh()
            verify.assert_not_called()

    def test_restart_wall_mono_and_clock_fault(self):
        self.proof['observed_mono']-=r.MAX_AGE
        self.save()
        self.assertEqual(rcode(r.Resident(self.path,0).answer(query(),'udp')),2)
        self.proof['observed_mono']=r.boot_seconds()
        self.save()
        worker=r.Resident(self.path,0)
        self.assertGreater(worker.remaining(),0)
        with patch.object(r.time,'time',return_value=self.proof['observed_at']-1):
            self.assertEqual(rcode(worker.answer(query(),'udp')),2)
        self.assertTrue(r.read_json(self.path/'cache.json')['clock_fault'])
        worker=r.Resident(self.path,0)
        self.assertEqual(rcode(worker.answer(query(),'udp')),2)

    def test_foreign_boot_uses_original_observed_at(self):
        self.proof.update(boot='00000000-0000-4000-8000-000000000002',observed_at=time.time()-r.MAX_AGE-3)
        self.save()
        self.assertEqual(rcode(r.Resident(self.path,0).answer(query(),'tcp')),2)

    def test_verified_needs_two_targets_pins_same_route_and_peer(self):
        topology=({'tunnel_if':'utun2'},('127.0.0.1',1234),None)
        with patch.object(r,'peer_snapshot',return_value=peer()),patch.object(r.connect,'topology',return_value=topology),patch.object(
                r.connect,'curl',return_value={'ok':True}) as curl:
            out=r.verified(FP)
            self.assertEqual(out['ip'],IP)
            self.assertEqual({(c.args[0],c.kwargs['pin']) for c in curl.call_args_list},set(r.connect.TARGETS.items()))
            self.assertTrue(all(c.args[1]=='utun2' and c.kwargs['healthy_control'] is True and set(c.kwargs)=={'pin','healthy_control'} for c in curl.call_args_list))
            curl.side_effect=[{'ok':True},{'ok':False}]
            with self.assertRaisesRegex(RuntimeError,'tls-proof'):
                r.verified(FP)
        with patch.object(r,'peer_snapshot',side_effect=[peer(),peer('1.1.1.1')]),patch.object(r.connect,'topology',return_value=topology),patch.object(
                r.connect,'curl',return_value={'ok':True}):
            with self.assertRaisesRegex(RuntimeError,'network-changed'):
                r.verified(FP)

    def test_seed_records_only_numeric_timings_and_uses_the_healthy_budget(self):
        top=({'tunnel_if':'utun1'},None,None)
        ok=dict(ok=True,rc=0,http=200,verify_rc=0,remote_ip='private-address',
                timings_ms=dict(connect=500,appconnect=5300,total=5400))
        bad=dict(ok=False,rc=28,http=0,verify_rc=0,timings_ms=dict(connect=800,appconnect=0,total=12000))
        with patch.object(r,'peer_snapshot',return_value=peer()),patch.object(r.connect,'topology',return_value=top),patch.object(
                r.connect,'curl',side_effect=[ok,bad]*3) as curl:
            with self.assertRaises(r.SeedProofFailure) as error:
                r.seed(self.path,0)
        self.assertTrue(all(call.kwargs['healthy_control'] for call in curl.call_args_list))
        self.assertEqual(error.exception.evidence['phase'],'pinned-https')
        self.assertEqual([row['appconnect_ms'] for row in error.exception.evidence['tls_targets']],[5300,0])
        self.assertEqual(error.exception.evidence['tls_targets'][1]['rc'],28)
        self.assertNotIn('private-address',json.dumps(error.exception.evidence))
        self.assertFalse((self.path/'cache.json').exists())
        self.assertEqual(r.read_json(self.path/'seed-check.json')['phase'],'pinned-https')

    def test_whole_pair_retry_requires_an_identical_node_and_network(self):
        ok=dict(ok=True,rc=0,http=200,verify_rc=0,timings_ms=dict(connect=22,appconnect=146,total=350))
        # Actual failing shape: TCP made progress, TLS did not finish, Apple
        # curl reported verify_rc=1 together with its timeout (rather than 60).
        timeout=dict(ok=False,rc=28,http=0,verify_rc=1,timings_ms=dict(connect=1,appconnect=0,total=8001))
        hosts=list(r.connect.TARGETS)
        topology=({'tunnel_if':'utun1'},None,None)
        def run(pairs,out=None,sockets=None,elapsed=None):
            sampled={host:0 for host in hosts}
            def curl(host,*args,**kwargs):
                i=sampled[host]
                sampled[host]+=1
                if elapsed is not None:
                    elapsed[0]=34
                return pairs[i][hosts.index(host)]
            with patch.object(r.connect,'curl',side_effect=curl),patch.object(r.connect,'topology',return_value=topology),patch.object(
                    r,'peer_snapshot',side_effect=sockets,return_value=peer()),patch.object(
                    r.time,'monotonic',side_effect=(lambda:elapsed[0]) if elapsed is not None else None,
                    return_value=0):
                r.verified(FP,IP,evidence=out)
            return sampled
        evidence={}
        counts=run([(timeout,ok),(ok,ok)],evidence)
        self.assertEqual(list(counts.values()),[2,2])
        self.assertEqual([[t['ok'] for t in x['tls_targets']] for x in evidence['rounds']],[[False,True],[True,True]])
        self.assertTrue(all(x['binding_verified'] and x['peer_verified'] for x in evidence['rounds']))
        # Field observation: TLS verified, TCP rounded to 0 ms, no HTTP status.
        response_timeout=dict(timeout,verify_rc=0,timings_ms=dict(connect=0,appconnect=2858,total=12006))
        evidence={}
        self.assertEqual(list(run([(response_timeout,ok),(ok,ok)],evidence).values()),[2,2])
        self.assertEqual([[t['ok'] for t in x['tls_targets']] for x in evidence['rounds']],
                         [[False,True],[True,True]])
        early_timeout=dict(timeout,timings_ms=dict(connect=0,appconnect=0,total=8004))
        self.assertEqual(list(run([(ok,early_timeout),(ok,ok)]).values()),[2,2])
        empty_reply=dict(response_timeout,rc=52,timings_ms=dict(connect=0,appconnect=2393,total=11623))
        self.assertEqual(list(run([(ok,empty_reply),(ok,ok)]).values()),[2,2])
        with self.assertRaisesRegex(RuntimeError,'tls-proof-failed'):
            run([(ok,empty_reply)]*3)
        with self.assertRaisesRegex(RuntimeError,'tls-proof-failed'):
            run([(response_timeout,ok),(ok,response_timeout),(response_timeout,ok)])
        evidence={}
        with self.assertRaisesRegex(RuntimeError,'tls-proof-failed'):
            run([(timeout,ok),(ok,timeout),(timeout,ok)],evidence)
        self.assertEqual(len(evidence['rounds']),3)
        for bad_pair in ((dict(timeout,rc=60),ok),(dict(timeout,verify_rc=20),ok),
                         (dict(early_timeout,rc=52),ok),(dict(empty_reply,verify_rc=1),ok),
                         (dict(empty_reply,http=502),ok),(empty_reply,empty_reply),
                         (dict(timeout,http=401),ok),(timeout,timeout),(response_timeout,response_timeout),
                         (dict(response_timeout,rc=60),ok),(dict(response_timeout,http=403),ok),
                         (dict(response_timeout,timings_ms=dict(connect=1,appconnect=14,total=12)),ok),
                         (dict(timeout,timings_ms=dict(connect=1,appconnect=100,total=12000)),ok)):
            with self.subTest(bad_pair=bad_pair),self.assertRaisesRegex(RuntimeError,'tls-proof-failed'):
                run([bad_pair])
        evidence={}
        with self.assertRaisesRegex(RuntimeError,'network-changed'):
            run([(timeout,ok)],evidence,sockets=[peer(),peer(),peer(source='other-source')])
        self.assertEqual(len(evidence['rounds']),1)
        evidence={}
        with self.assertRaisesRegex(RuntimeError,'upstream-address-changed'):
            run([(timeout,ok)],evidence,sockets=[peer(),peer('1.1.1.1')])
        self.assertFalse(evidence['rounds'][0]['peer_verified'])
        evidence={}
        with self.assertRaisesRegex(RuntimeError,'proof-deadline'):
            run([(timeout,ok)],evidence,elapsed=[0])
        self.assertEqual(len(evidence['rounds']),1)
        self.assertEqual(evidence['phase'],'proof-deadline')

    def test_ambiguous_peer_never_persisted(self):
        rows=[(ipaddress.ip_address('192.0.2.1'),ipaddress.ip_address(ip),8001) for ip in (IP,'1.1.1.1')]
        with patch.object(r.endpoint,'outer_peers',return_value=rows),self.assertRaisesRegex(RuntimeError,'ambiguous-peer'):
            r.peer_snapshot()

    def test_new_peer_cannot_be_adopted_by_automatic_refresh_or_reseeding(self):
        self.save()
        with patch.object(r,'peer_snapshot',return_value=peer('1.1.1.1')),patch.object(r.connect,'curl') as curl:
            worker=r.Resident(self.path,0)
            worker.refresh()
            curl.assert_not_called()
        persisted=r.read_json(self.path/'cache.json')
        self.assertEqual(persisted['proof'],self.proof)
        self.assertTrue(persisted['peer_changed'])
        restarted=r.Resident(self.path,0)
        self.assertTrue(restarted.record()['peer_changed'])
        self.assertEqual(rcode(restarted.answer(query(),'udp')),2)
        with patch.object(r,'verified') as verify:
            restarted.refresh()
            with self.assertRaisesRegex(RuntimeError,'manual-reenrollment-required'):
                r.seed(self.path,0)
            verify.assert_not_called()

    def test_existing_registration_cannot_move_to_a_new_network(self):
        self.save()
        with patch.object(r,'verified',return_value={**self.proof,'binding':'e'*64}):
            with self.assertRaisesRegex(RuntimeError,'manual-reenrollment-required'):
                r.seed(self.path,0)
        self.assertEqual(r.read_json(self.path/'cache.json')['proof'],self.proof)

    def test_secure_state_and_refresh_is_atomic(self):
        self.save()
        old=r.read_json(self.path/'cache.json')
        worker=r.Resident(self.path,0)
        with patch.object(r,'verified',side_effect=RuntimeError('no')):
            worker.refresh()
        self.assertEqual(old,r.read_json(self.path/'cache.json'))
        with patch.object(r,'verified',return_value={**self.proof,'observed_at':time.time(),'generation':'2'*24,'service_key':SERVICE}):
            worker.refresh()
        self.assertEqual(r.read_json(self.path/'cache.json')['proof']['generation'],'2'*24)
        self.assertEqual((self.path/'cache.json').stat().st_mode&0o777,0o600)
        link=self.path/'link.json'
        link.symlink_to('cache.json')
        with self.assertRaises(OSError):
            r.read_json(link)
        (self.path/'cache.json').chmod(0o644)
        with self.assertRaises(RuntimeError):
            r.read_json(self.path/'cache.json')

    def test_background_evidence_and_failed_refresh_preserve_prior_deadline(self):
        self.save()
        worker=r.Resident(self.path,0)
        topology=({'tunnel_if':'utun1'},None,None)
        with patch.object(r,'peer_snapshot',return_value=peer()),patch.object(r.connect,'topology',return_value=topology),patch.object(
                r.connect,'curl',side_effect=[{'ok':True},{'ok':False}]):
            worker.refresh()
        status=worker.record()
        self.assertEqual(status['last_refresh'],'no-new-proof')
        self.assertEqual(status['background_proof'].pop('rounds')[0]['peer_verified'],True)
        self.assertEqual(status['background_proof'],dict(attempt=1,phase='pinned-https',tls_ok=1,
                         same_endpoint=False,from_generation=GEN,to_generation=None,
                         tls_targets=[r.probe_summary({'ok':True}),r.probe_summary({'ok':False})]))
        self.assertEqual(self.proof,r.read_json(self.path/'cache.json')['proof'])
        self.assertEqual(rcode(worker.answer(query(),'udp')),0)
        with patch.object(r.time,'time',return_value=self.proof['observed_at']+r.MAX_AGE+1):
            self.assertEqual(rcode(worker.answer(query(),'tcp')),2)
        with patch.object(r,'peer_snapshot',return_value=peer()),patch.object(r.connect,'topology',return_value=topology),patch.object(
                r.connect,'curl',return_value={'ok':True}):
            worker=r.Resident(self.path,0)
            worker.refresh()
        status=worker.record()
        generation=r.read_json(self.path/'cache.json')['proof']['generation']
        self.assertNotEqual(generation,GEN)
        self.assertEqual(status['background_proof'].pop('rounds')[0]['binding_verified'],True)
        self.assertEqual(status['background_proof'],dict(attempt=1,phase='committed',tls_ok=2,same_endpoint=True,
                                                        from_generation=GEN,to_generation=generation,
                                                        tls_targets=[r.probe_summary({'ok':True})]*2))
        self.assertEqual(status['generation'],generation)
        for value in (HOST,IP,FP,BIND):
            self.assertNotIn(value,json.dumps(status))

    def test_cache_write_failure_does_not_publish_a_new_proof(self):
        self.save()
        worker=r.Resident(self.path,0)
        new={**self.proof,'observed_at':time.time(),'generation':'2'*24,'service_key':SERVICE}
        with patch.object(r,'verified',return_value=new),patch.object(r,'write_json',side_effect=OSError('private')):
            worker.refresh()
        status=worker.record()
        self.assertEqual(status['generation'],GEN)
        self.assertEqual(status['last_refresh'],'no-new-proof')
        self.assertEqual(status['background_proof']['phase'],'commit')
        self.assertIsNone(status['background_proof']['to_generation'])

    def test_serve_schedules_immediate_background_check_and_no_duplicate(self):
        stop=Mock()
        stop.is_set.side_effect=(False,False,True)
        worker=MagicMock()
        worker.proof=self.proof
        with patch.object(r,'Resident') as listener,patch.object(r.signal,'signal'),patch.object(
                r.threading,'Event',return_value=stop),patch.object(r.threading,'Thread') as thread,patch.object(
                r,'read_json',return_value={}),patch.object(r,'write_json'):
            thread.return_value.is_alive.return_value=False
            listener.return_value.__enter__.return_value=worker
            self.assertEqual(r.serve(self.path,0),{'stopped':True})
            thread.assert_called_once_with(target=worker.refresh,daemon=True)
            thread.return_value.start.assert_called_once_with()
            self.assertEqual(worker.record.call_count,2)

    def test_readiness_reasons_and_foreground_only_private_reads(self):
        self.save()
        worker=r.Resident(self.path,0)
        self.identity.side_effect=PermissionError(1,'private-detail')
        self.assertEqual(worker.record()['readiness_reason'],'ready')
        with patch.object(r,'peer_snapshot',return_value=peer()) as read_peer,patch.object(r.connect,'topology',return_value=(
                {'tunnel_if':'utun1'},None,None)),patch.object(r.connect,'curl',return_value={'ok':True}):
            worker.refresh()
            self.assertEqual(worker.record()['last_refresh'],'verified')
            self.assertTrue(all(call.args==(PORT,) for call in read_peer.call_args_list))
        self.identity.assert_not_called()
        for failure,reason in [(RuntimeError('wifi-link-unavailable'),'wifi-link-unavailable'),
                               (PermissionError(1,'private-detail'),'network-binding-unavailable')]:
            self.binding.side_effect=failure
            status=worker.record()
            self.assertFalse(status['ready'])
            self.assertEqual(status['readiness_reason'],reason)
            self.assertNotIn('private-detail',json.dumps(status))
        self.binding.side_effect=None
        self.binding.return_value=('b'*64,HOTSPOT)
        self.assertEqual(worker.record()['readiness_reason'],'enrolled-network-mismatch')
        self.assertEqual(rcode(worker.answer(query(),'tcp')),2)
        self.binding.return_value=(SERVICE,BIND)
        self.assertEqual(worker.record()['readiness_reason'],'ready')

    def test_legacy_enrollment_requires_interactive_confirmation(self):
        del self.proof['binding'],self.proof['outer_port']
        self.save()
        worker=r.Resident(self.path,0)
        self.assertEqual(worker.record()['readiness_reason'],'legacy-enrollment-requires-reseed')
        worker.refresh()
        self.assertFalse(worker.record()['ready'])

    def test_roaming_serves_exact_host_over_loopback_udp_and_tcp_without_renewing(self):
        self.proof['service_key']=SERVICE
        self.save()
        self.binding.return_value=(SERVICE,HOTSPOT)
        with r.Resident(self.path,0) as worker:
            original=r.read_json(self.path/'cache.json')['proof']
            def exchange(packet,tcp):
                typ=r.socket.SOCK_STREAM if tcp else r.socket.SOCK_DGRAM
                with r.socket.socket(r.socket.AF_INET,typ) as sock:
                    sock.settimeout(2)
                    sock.connect(('127.0.0.1',worker.port))
                    if tcp:
                        sock.sendall(len(packet).to_bytes(2,'big')+packet)
                        end=time.monotonic()+2
                        size=int.from_bytes(r.dns.recv_exact(sock,2,end),'big')
                        return r.dns.recv_exact(sock,size,end)
                    sock.sendall(packet)
                    return sock.recv(512)
            for tcp in (False,True):
                reply=exchange(query(),tcp)
                self.assertEqual(rcode(reply),0)
                self.assertEqual(reply[-4:],ipaddress.IPv4Address(IP).packed)
                self.assertEqual(r.dns.DNS.unpack_from(exchange(query(kind=28),tcp))[3],0)
                self.assertEqual(rcode(exchange(query('other.example'),tcp)),5)
                self.assertEqual(rcode(exchange(query(kind=16),tcp)),5)
            row=worker.record()
            self.assertFalse(row['ready'])
            self.assertTrue(row['bootstrap_only'])
            self.assertEqual(row['readiness_reason'],'roaming-bootstrap-only')
            self.assertEqual(original,r.read_json(self.path/'cache.json')['proof'])

    def test_roaming_does_not_extend_expiry_or_allow_different_service(self):
        self.proof['service_key']=SERVICE
        self.save()
        worker=r.Resident(self.path,0)
        self.binding.return_value=(SERVICE,HOTSPOT)
        with patch.object(r,'boot_seconds',return_value=self.proof['observed_mono']+r.MAX_AGE-2.5):
            reply=worker.answer(query(),'udp')
            self.assertEqual(int.from_bytes(reply[-10:-6],'big'),2)
        with patch.object(r,'boot_seconds',return_value=self.proof['observed_mono']+r.MAX_AGE):
            self.assertEqual(rcode(worker.answer(query(),'tcp')),2)
            self.assertEqual(worker.record()['readiness_reason'],'proof-expired')
        self.binding.return_value=('b'*64,HOTSPOT)
        self.assertEqual(rcode(worker.answer(query(),'udp')),2)
        with patch.object(r,'peer_snapshot') as peer_read:
            worker.refresh()
            peer_read.assert_not_called()
        self.assertEqual(r.read_json(self.path/'cache.json')['proof'],self.proof)

    def test_migration_and_roaming_require_fresh_full_proof_before_commit(self):
        self.save()
        worker=r.Resident(self.path,0)
        topology=({'tunnel_if':'utun1'},None,None)
        with patch.object(r,'peer_snapshot',return_value=peer()),patch.object(r.connect,'topology',return_value=topology),patch.object(
                r.connect,'curl',return_value={'ok':True}) as curl:
            worker.refresh()
            old=r.read_json(self.path/'cache.json')['proof']
            self.assertEqual((old['service_key'],old['binding']),(SERVICE,BIND))
            self.binding.return_value=(SERVICE,HOTSPOT)
            curl.return_value={'ok':False}
            worker.refresh()
            self.assertFalse(worker.record()['ready'])
            self.assertEqual(r.read_json(self.path/'cache.json')['proof'],old)
            curl.return_value={'ok':True}
            # Even after both TLS probes pass a second handover at commit cancels the new proof.
            self.binding.side_effect=[(SERVICE,HOTSPOT),(SERVICE,HOTSPOT),(SERVICE,BIND)]
            worker.refresh()
            self.assertEqual(r.read_json(self.path/'cache.json')['proof'],old)
            self.binding.side_effect=None
            worker.refresh()
            new=r.read_json(self.path/'cache.json')['proof']
            self.assertTrue(worker.record()['ready'])
            self.assertNotEqual(new['generation'],old['generation'])
            self.assertEqual((new['service_key'],new['binding'],new['ip']),(SERVICE,HOTSPOT,IP))
            self.assertGreater(new['observed_at'],old['observed_at'])
            self.assertEqual(rcode(r.Resident(self.path,0).answer(query(),'tcp')),0)
            self.binding.return_value=(SERVICE,BIND)
            self.assertTrue(worker.record()['bootstrap_only'])
        self.identity.assert_not_called()

    def test_real_loopback_readiness_probes_never_answer_original_name(self):
        self.save()
        with r.exclusive(self.path),r.Resident(self.path,0) as worker:
            first=worker.record()
            self.assertTrue(r.control(worker.port,'udp') and r.control(worker.port,'tcp'))
            worker.record()
            row=r.status(self.path,worker.port,probe=True)
            self.assertEqual(row['instance'],first['instance'])
            self.assertTrue(row['alive'] and row['ready'] and row['loopback_verified'])
            self.assertEqual(row['counters']['udp_a_answer'],0)
            self.assertEqual(row['counters']['tcp_a_answer'],0)
            self.assertGreater(row['counters']['tcp_refused_other'],0)
            self.assertNotIn(HOST,json.dumps(row))
            self.assertNotIn(IP,json.dumps(row))
        self.assertFalse(r.status(self.path,worker.port)['alive'])


class BindingTests(unittest.TestCase):
    def test_service_and_gateway_are_stable_across_vpn_reconnects(self):
        service='* (Connected)      '+BOOT+' VPN (com.liguangming.Shadowrocket) "Shadowrocket"   [VPN:com.liguangming.Shadowrocket]'
        wifi='Router : 192.0.2.1\nLinkStatusActive : TRUE\n'
        arp='? (192.0.2.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n'
        def binding(service_row,arp_row):
            with patch.object(r.connect,'command',side_effect=(service_row,wifi,arp_row)):
                return r.runtime_binding()
        expected=binding(service,arp)
        self.assertEqual(expected,binding(service.replace('(Connected)','(Connecting)'),arp))
        self.assertEqual(expected,binding(service.replace('(Connected)','(Disconnected)'),arp))
        self.assertNotEqual(expected,binding(service,arp.replace('0:1 on','0:2 on')))
        with self.assertRaisesRegex(RuntimeError,'vpn-service-unavailable'):
            binding(service.replace('com.liguangming.Shadowrocket','com.other'),arp)
        with self.assertRaisesRegex(RuntimeError,'wifi-router-identity-unavailable'):
            binding(service,arp.replace('en0','en5'))
