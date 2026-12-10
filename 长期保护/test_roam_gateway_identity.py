"""Offline fixtures for new Wi-Fi networks and SSIDs that share a gateway."""
from importlib import util
from pathlib import Path
import ipaddress
import time
import unittest
from unittest.mock import patch


def load_module(name, path):
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


resident = load_module("gateway_test_resolver", Path(__file__).resolve().with_name("resident_node_resolver.py"))
BOOT = "00000000-0000-4000-8000-000000000003"
SERVICE_ROW = f'* (Connected) {BOOT} VPN (com.liguangming.Shadowrocket) "Shadowrocket" [VPN:com.liguangming.Shadowrocket]'
NODE = "enrolled.example"
PEER = "1.1.1.1"


def inventory(ssid, router="192.0.2.1", mac="02:00:00:00:00:01"):
    return [SERVICE_ROW, f"Router : {router}\nLinkStatusActive : TRUE\nSSID : {ssid}\n",
            f"? ({router}) at {mac} on en0 ifscope [ethernet]"]


def query(name):
    wire = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return resident.dns.DNS.pack(11, 256, 1, 0, 0, 0) + wire + b"\0\0\1\0\1"


class OfflineGatewayTests(unittest.TestCase):
    def setUp(self):
        self.rows = inventory("original")
        self.patch(resident.connect, "command", side_effect=self.read_inventory)
        self.patch(resident, "boot_id", return_value=BOOT)
        self.patch(resident.dns.NodeResolver, "_init_listener", return_value=None)
        service, binding = resident.runtime_path()
        self.proof = dict(service_key=service, binding=binding, observed_at=time.time()-5,
                          observed_mono=resident.boot_seconds()-5, boot=BOOT, generation="a"*24,
                          fingerprint="b"*64, outer_port=20999, ip=PEER, host=NODE)
        self.patch(resident,"read_json",return_value={"port":0,"last_wall":self.proof["observed_at"],"proof":self.proof})
        self.patch(resident,"write_json")
        self.worker = resident.Resident(Path("/offline-fixture-only"), 0)
        self.worker.port = 0

    def patch(self, target, name, **kwargs):
        replacement = patch.object(target, name, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def read_inventory(self, command):
        return self.rows[{"/usr/sbin/scutil":0, "/usr/sbin/ipconfig":1, "/usr/sbin/arp":2}[command[0]]]

    def ask(self, name):
        reply = self.worker.answer(query(name), "udp")
        return resident.dns.DNS.unpack_from(reply)[1] & 15, reply[-4:]

    def test_two_never_seen_gateways_only_bootstrap_enrolled_host(self):
        for label, gateway, mac in (("wifi", "192.0.2.101","02:00:00:00:00:02"),
                                    ("handset","198.51.100.10","02:00:00:00:00:03")):
            with self.subTest(network=label):
                self.rows = inventory(label,gateway,mac)
                self.assertEqual(self.ask(NODE), (0, ipaddress.ip_address(PEER).packed))
                self.assertEqual(self.ask("other.example")[0], 5)
                self.assertEqual(self.worker.readiness_reason, "roaming-bootstrap-only")
                self.assertEqual(self.worker.proof, self.proof)

    def test_new_ssid_on_same_gateway_indistinguishable_to_resolver(self):
        self.rows = inventory("unseen-second-ssid")
        self.assertEqual(resident.runtime_path(), (self.proof["service_key"],self.proof["binding"]))
        self.assertEqual(self.ask(NODE), (0,ipaddress.ip_address(PEER).packed))
        self.assertEqual(self.worker.readiness_reason, "ready")
        self.assertEqual(self.ask("other.example")[0], 5)
        self.assertEqual(self.worker.proof["generation"],self.proof["generation"])

    def test_unknown_gateway_latches_positive_change_of_upstream(self):
        self.rows = inventory("unseen","198.51.100.11","02:00:00:00:00:07")
        self.patch(resident, "peer_snapshot", return_value=("8.8.8.8", frozenset()))
        tls = self.patch(resident.connect,"curl")
        self.worker.refresh()
        tls.assert_not_called()
        self.assertTrue(self.worker.peer_changed)
        self.assertEqual(self.ask(NODE)[0], 2)
        self.assertEqual(self.worker.proof["ip"], PEER)


if __name__ == "__main__":
    unittest.main()
