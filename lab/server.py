"""A minimal HTTPS server presenting the lab's self-signed certificate."""

from __future__ import annotations

import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args: object) -> None:
        pass


class QuietServer(HTTPServer):
    # certaudit only completes the TLS handshake to read the cert, then disconnects, which the
    # handler sees as a broken pipe. That is expected here, so do not print a traceback for it.
    def handle_error(self, request: object, client_address: object) -> None:
        pass


if __name__ == "__main__":
    port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)  # recommended secure server context
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # refuse the legacy TLS 1.0/1.1 protocols
    ctx.load_cert_chain(cert, key)
    httpd = QuietServer(("127.0.0.1", port), Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()
