"""Local TLS origin for integration tests. No external network or probe required."""
import hashlib
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from gateway import fetch


def transfer(data):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302 if self.path == "/redirect" else 200)
            self.send_header("Content-Length", 131073 if self.path == "/large" else len(data))
            self.end_headers()
            if self.path in ("/ok", "/short"):
                self.wfile.write(data if self.path == "/ok" else data[:-1])

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Handler) as server:
        cert, key = Path(tmp, "cert.pem"), Path(tmp, "tls.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
                        "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], check=True, stderr=subprocess.PIPE)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        origin = f"https://127.0.0.1:{server.server_port}"
        digest = hashlib.sha256(data).hexdigest()
        try:
            for url, pin, ca in [(origin + "/ok", digest, None),
                                 (origin + "/ok", "0" * 64, cert),
                                 (origin.replace("https:", "http:"), digest, cert),
                                 *[(origin + path, digest, cert)
                                   for path in ("/redirect", "/large", "/short")]]:
                try:
                    fetch(url, pin, ca)
                except (ValueError, ssl.SSLCertVerificationError):
                    continue
                raise AssertionError(f"Accepted invalid download from {url}")
            return fetch(origin + "/ok", digest, cert)
        finally:
            server.shutdown()
            worker.join()
