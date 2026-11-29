import unittest
from unittest.mock import patch
import nova_active

class ScopeTests(unittest.TestCase):
    def test_private_and_loopback(self):
        self.assertEqual(nova_active.normalize_target("192.168.56.10"), "192.168.56.10")
        self.assertEqual(nova_active.normalize_target("127.0.0.1"), "127.0.0.1")
    def test_reject_public_hostname_and_cidr(self):
        for target in ("8.8.8.8", "lab.local", "192.168.1.0/24"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                nova_active.normalize_target(target)

class PortTests(unittest.TestCase):
    def test_parse_ranges(self):
        self.assertEqual(nova_active.parse_ports("22,80,8000-8002"), [22,80,8000,8001,8002])
    def test_bounds(self):
        for ports in ("0,80", "1-257", "65536"):
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                nova_active.parse_ports(ports)

class ScanTests(unittest.TestCase):
    @patch("nova_active.probe_service")
    def test_report_counts_open_ports_and_caps_workers(self, probe):
        probe.side_effect=lambda host, port: {"port":port,"state":"open" if port==80 else "closed_or_filtered"}
        report=nova_active.scan("192.168.56.10",[22,80],workers=99)
        self.assertEqual(report["summary"],{"scanned":2,"open":1})
        self.assertEqual(report["scope"]["workers"],nova_active.MAX_WORKERS)
        self.assertEqual([x["port"] for x in report["results"]],[80])

if __name__=="__main__": unittest.main()
