import socket, unittest
from unittest.mock import patch
from nova_recon import normalize_domain, resolve_domain, build_report

class ReconTests(unittest.TestCase):
    def test_normalize(self): self.assertEqual(normalize_domain("Example.COM."),"example.com")
    def test_url_origin(self): self.assertEqual(normalize_domain("https://example.com/"),"example.com")
    def test_reject_path(self):
        with self.assertRaises(ValueError): normalize_domain("https://example.com/admin")
    def test_reject_single_label(self):
        with self.assertRaises(ValueError): normalize_domain("localhost")
    @patch("nova_recon.socket.getaddrinfo")
    def test_exact_host_resolution(self,mock):
        mock.return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,"",("192.0.2.1",0))]
        self.assertEqual(resolve_domain("example.com")["addresses"],["192.0.2.1"])
        mock.assert_called_once_with("example.com",None,type=socket.SOCK_STREAM)
    @patch("nova_recon.resolve_domain",return_value={"status":"ok","addresses":[]})
    def test_dns_only_no_tls(self,mock):
        report=build_report("example.com")
        self.assertNotIn("tls",report)
        self.assertEqual(report["scope"]["mode"],"dns_only")

if __name__=="__main__": unittest.main()
