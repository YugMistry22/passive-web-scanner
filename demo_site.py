"""Local fixtures: weaker and stronger response configurations, not a real app."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/hardened")
            self.send_header("Set-Cookie", "demo_redirect=demo-only; Path=/")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        if self.path == "/outside":
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/")
            self.end_headers()
            return
        if self.path == "/api":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"demo":true}')
            return
        hardened = self.path == "/hardened"
        self.send_response(200 if self.path in {"/", "/weak", "/hardened"} else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if hardened:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            # Synthetic cookie for inspection only; no login or session is implemented.
            self.send_header("Set-Cookie", "demo_session=demo-only; Secure; HttpOnly; SameSite=Strict; Path=/")
        else:
            self.send_header("Set-Cookie", "demo_session=demo-only; Path=/")
        self.end_headers()
        page = ("<!doctype html><html lang='en'><meta charset='utf-8'>"
                "<title>Scanner lab</title><h1>Scanner lab</h1>"
                f"<p>{'Hardened headers' if hardened else 'Weak headers'} demonstration.</p>"
                "<p>Local HTTP is intentional. This page contains only synthetic data.</p></html>")
        self.wfile.write(page.encode())


def main():
    parser = argparse.ArgumentParser(description="Start the scanner's loopback-only demonstration server.")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
    print(f"Demo: http://127.0.0.1:{server.server_port}/weak", flush=True)
    print("Compare /hardened, /redirect and /api. Ctrl+C stops the server.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
