import contextlib
import io
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from demo_site import DemoHandler
from passive_web_scanner.checks import analyze
from passive_web_scanner.cli import main
from passive_web_scanner.models import Finding, Report, Response
from passive_web_scanner.reporting import html_report, save_report
from passive_web_scanner.scanner import normalize_url, scan


class QuietHandler(DemoHandler):
    requests_seen = []

    def do_GET(self):
        self.requests_seen.append(self.path)
        super().do_GET()

    def log_message(self, *args):
        pass


def response(headers=(), url="https://lab.test/", status=200):
    return Response(url, status, [("Content-Type", "text/html"), *headers], "TLSv1.3", True)


def finding(findings, check):
    return next(f for f in findings if f.check == check)


class CheckTests(unittest.TestCase):
    def test_report_only_csp_does_not_count_as_enforced(self):
        result = analyze([response([("Content-Security-Policy-Report-Only", "default-src 'none'")])])
        self.assertEqual(finding(result, "Content Security Policy").status, "REVIEW")

    def test_csp_frame_ancestors_replaces_x_frame_options(self):
        result = analyze([response([("Content-Security-Policy", "frame-ancestors *"),
                                    ("X-Frame-Options", "DENY")])])
        self.assertEqual(finding(result, "Framing control").status, "REVIEW")

    def test_csp_framing_without_legacy_header(self):
        result = analyze([response([("Content-Security-Policy", "frame-ancestors 'none'")])])
        self.assertEqual(finding(result, "Framing control").status, "PASS")

    def test_hsts_zero_and_malformed_are_review(self):
        for value in ("max-age=0", "max-age=-3", "max-age=oops", "includeSubDomains"):
            with self.subTest(value=value):
                self.assertEqual(finding(analyze([response([("Strict-Transport-Security", value)])]),
                                         "HSTS").status, "REVIEW")

    def test_hsts_valid_positive_age(self):
        result = analyze([response([("Strict-Transport-Security", "max-age=31536000; includeSubDomains")])])
        self.assertEqual(finding(result, "HSTS").status, "PASS")

    def test_long_numeric_hsts_does_not_crash(self):
        result = analyze([response([("Strict-Transport-Security", "max-age=" + "9" * 5000)])])
        self.assertEqual(finding(result, "HSTS").status, "PASS")

    def test_cookies_with_expires_comma_and_multiple_headers(self):
        r = response([("Set-Cookie", "first=secret-one; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax"),
                      ("Set-Cookie", "second=secret-two; SameSite=None")])
        result = analyze([r])
        self.assertEqual(sum(f.check == "Cookie Secure" for f in result), 2)
        self.assertEqual(finding(result, "SameSite=None requires Secure").status, "REVIEW")
        rendered = json.dumps([vars(f) for f in result])
        self.assertNotIn("secret-one", rendered)
        self.assertNotIn("secret-two", rendered)

    def test_cookie_prefix_requirements(self):
        result = analyze([response([("Set-Cookie", "__Host-session=value; Secure; Path=/wrong; Domain=lab.test")])])
        self.assertEqual(finding(result, "__Host- cookie constraints").status, "REVIEW")

    def test_invalid_cookie_is_manual_review(self):
        result = analyze([response([("Set-Cookie", "not a valid cookie")])])
        self.assertEqual(finding(result, "Cookie parsing").status, "REVIEW")

    def test_non_html_skips_html_specific_checks(self):
        result = analyze([Response("https://lab.test/api", 200, [("Content-Type", "application/json")])])
        for check in ("Content Security Policy", "Framing control", "Referrer policy"):
            self.assertEqual(finding(result, check).status, "SKIP")

    def test_referrer_policy_uses_last_recognized_value(self):
        result = analyze([response([("Referrer-Policy", "no-referrer, unsafe-url, invalid")])])
        self.assertEqual(finding(result, "Referrer policy").status, "REVIEW")

    def test_header_names_are_case_insensitive(self):
        result = analyze([response([("x-content-type-options", "nosniff")])])
        self.assertEqual(finding(result, "MIME sniffing control").status, "PASS")


class URLTests(unittest.TestCase):
    def test_reject_invalid_urls_before_network(self):
        for url in ("file:///etc/passwd", "example.com", "https://u:p@lab.test/", "http://lab.test:99999/",
                    "http://lab.test:0/", "http://lab.test/\r\nX: injected", "http://lab.test\\other/"):
            with self.subTest(url=url), patch("passive_web_scanner.scanner.fetch_response") as fetch:
                with self.assertRaises(ValueError):
                    scan(url)
                fetch.assert_not_called()

    def test_normalization(self):
        self.assertEqual(normalize_url("https://EXAMPLE.com/a b#fragment"), "https://example.com/a%20b")
        self.assertEqual(normalize_url("http://[::1]:8000"), "http://[::1]:8000/")


class LocalIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def test_hardened_fixture_improves_checks(self):
        weak = scan(self.base + "/weak")
        strong = scan(self.base + "/hardened")
        self.assertTrue(weak.completed and strong.completed)
        self.assertLess(strong.counts["REVIEW"], weak.counts["REVIEW"])
        self.assertEqual(finding(strong.findings, "Transport").status, "REVIEW")
        self.assertEqual(finding(strong.findings, "HSTS").status, "SKIP")

    def test_relative_redirect_and_intermediate_cookie(self):
        report = scan(self.base + "/redirect")
        self.assertTrue(report.completed)
        self.assertEqual([r.status for r in report.responses], [302, 200])
        self.assertTrue(any("demo_redirect" in f.evidence for f in report.findings))

    def test_external_redirect_is_not_requested(self):
        with patch("passive_web_scanner.scanner.fetch_response", wraps=__import__(
                "passive_web_scanner.scanner", fromlist=["fetch_response"]).fetch_response) as fetch:
            report = scan(self.base + "/outside")
        self.assertFalse(report.completed)
        self.assertIn("out-of-scope", report.error)
        self.assertEqual(fetch.call_count, 1)

    def test_loop_and_redirect_limit(self):
        report = scan(self.base + "/loop")
        self.assertIn("loop", report.error)
        self.assertEqual(len(report.responses), 1)
        report = scan(self.base + "/redirect", max_redirects=0)
        self.assertIn("limit", report.error)
        self.assertEqual(len(report.responses), 1)

    def test_https_downgrade_stops_before_second_request(self):
        with patch("passive_web_scanner.scanner.fetch_response", return_value=response(
                [("Location", "http://lab.test/")], status=302)) as fetch:
            report = scan("https://lab.test/")
        self.assertIn("downgrade", report.error)
        self.assertEqual(fetch.call_count, 1)

    def test_explicit_extra_host_is_followed(self):
        with patch("passive_web_scanner.scanner.fetch_response", side_effect=[
            response([("Location", "https://www.lab.test/")], status=302),
            response(url="https://www.lab.test/")]) as fetch:
            report = scan("https://lab.test/", allow_hosts=("www.lab.test",))
        self.assertTrue(report.completed)
        self.assertEqual(fetch.call_count, 2)

    def test_cli_writes_reports_and_exit_status(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            json_path = Path(tmp) / "reports" / "scan.json"
            html_path = Path(tmp) / "reports" / "scan.html"
            code = main([self.base + "/weak", "--json", str(json_path), "--html", str(html_path)])
            self.assertEqual(code, 0)
            data = json.loads(json_path.read_text())
            self.assertTrue(data["completed"])
            self.assertNotIn("demo-only", json_path.read_text())
            self.assertNotIn("demo-only", html_path.read_text())
            self.assertEqual(main([self.base + "/weak", "--fail-on-review"]), 1)
            self.assertEqual(main([self.base + "/outside"]), 2)

    def test_cli_subprocess(self):
        result = subprocess.run([sys.executable, "-m", "passive_web_scanner", self.base + "/hardened"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASSIVE WEB SCANNER", result.stdout)


class TLSIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL executable required for local TLS fixture")
    def test_untrusted_certificate_rejected_and_explicit_ca_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
            subprocess.run([shutil.which("openssl"), "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=localhost",
                            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
                           check=True, capture_output=True, timeout=15)
            server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"https://127.0.0.1:{server.server_port}/hardened"
                rejected = scan(url)
                self.assertFalse(rejected.completed)
                self.assertIn("certificate verification failed", rejected.error)
                trusted = scan(url, ca_file=str(cert))
                self.assertTrue(trusted.completed, trusted.error)
                self.assertTrue(trusted.responses[0].certificate_verified)
                self.assertTrue(trusted.responses[0].tls_version.startswith("TLS"))
                self.assertEqual(finding(trusted.findings, "Transport").status, "PASS")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


class ReportTests(unittest.TestCase):
    def test_html_escapes_remote_content(self):
        report = Report("https://lab.test/<script>alert(1)</script>", "demo", completed=True)
        report.findings = [Finding("Example", "REVIEW", "<script>", '<img src=x onerror="alert(1)">', "Check <value>")]
        rendered = html_report(report)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("&lt;img", rendered)

    def test_json_does_not_export_arbitrary_or_cookie_headers(self):
        report = Report("https://lab.test/", "demo", responses=[response([
            ("Set-Cookie", "session=top-secret; Secure"), ("X-Secret-Debug", "hidden")])])
        rendered = json.dumps(report.to_dict())
        self.assertNotIn("top-secret", rendered)
        self.assertNotIn("hidden", rendered)
        self.assertIn("[redacted]", rendered)


if __name__ == "__main__":
    unittest.main()
