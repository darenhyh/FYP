"""Two local HTTPS websites for demonstrating the FYP assessment rules."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


CERT_DIR = Path(__file__).parent / "demo_certs"
CA_KEY = CERT_DIR / "demo-ca.key"
CA_CERT = CERT_DIR / "demo-ca.crt"
SERVER_KEY = CERT_DIR / "demo-server.key"
SERVER_CERT = CERT_DIR / "demo-server.crt"
PAGES = {
    "/site-one": {
        "title": "Northstar Studio",
        "description": "A sample business homepage protected by a restrictive response-header policy.",
        "csp": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'",
    },
    "/site-two": {
        "title": "Fieldnote Portfolio",
        "description": "A second sample site with a separate policy and the same HTTPS protections.",
        "csp": "default-src 'self'; form-action 'self'; frame-ancestors 'none'; connect-src 'self'",
    },
}


def response_headers(handler, page, body):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    handler.send_header("Content-Security-Policy", page["csp"])
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
    handler.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    handler.end_headers()
    handler.wfile.write(body)


def ensure_demo_certificates():
    """Create disposable loopback TLS credentials for this local demo only."""
    CERT_DIR.mkdir(exist_ok=True)
    if all(path.is_file() for path in (CA_KEY, CA_CERT, SERVER_KEY, SERVER_CERT)):
        return

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sentinel Local Demo CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_name)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ip_address("127.0.0.1")),
                x509.IPAddress(ip_address("::1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    private_key_format = serialization.PrivateFormat.TraditionalOpenSSL
    encryption = serialization.NoEncryption()
    CA_KEY.write_bytes(ca_key.private_bytes(serialization.Encoding.PEM, private_key_format, encryption))
    CA_CERT.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    SERVER_KEY.write_bytes(server_key.private_bytes(serialization.Encoding.PEM, private_key_format, encryption))
    SERVER_CERT.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))


class DemoHttpsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        page = PAGES.get(urlsplit(self.path).path)
        if page is None:
            self.send_error(404, "Demo page not found. Try /site-one or /site-two.")
            return
        title = page["title"]
        body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title></head><body><main>
<p>Local HTTPS configuration demo</p><h1>{title}</h1><p>{page['description']}</p>
<p>This site is for local FYP demonstrations. The project creates a disposable demo CA to validate certificates on loopback addresses. Do not use these test certificates or keys for a public website.</p>
</main></body></html>""".encode("utf-8")
        response_headers(self, page, body)

    def log_message(self, fmt, *args):
        print(f"[demo-https] {self.address_string()} - {fmt % args}")


class HttpRedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path not in PAGES:
            self.send_error(404, "Demo page not found. Try /site-one or /site-two.")
            return
        self.send_response(301)
        self.send_header("Location", f"https://127.0.0.1:5443{path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        print(f"[demo-http] {self.address_string()} - {fmt % args}")


def main():
    ensure_demo_certificates()
    tls_server = ThreadingHTTPServer(("127.0.0.1", 5443), DemoHttpsHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERT_DIR / "demo-server.crt", CERT_DIR / "demo-server.key")
    tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
    http_server = ThreadingHTTPServer(("127.0.0.1", 5100), HttpRedirectHandler)

    print("Local HTTPS demo websites:")
    print("  HTTP entry with HTTPS redirect: http://127.0.0.1:5100/site-one")
    print("  Direct HTTPS website:          https://127.0.0.1:5443/site-two")
    print("Generated demo certificates are trusted by the scanner only for loopback URLs.")
    print("Press Ctrl+C to stop both demo servers.")
    tls_server.daemon_threads = True
    http_server.daemon_threads = True
    import threading
    tls_thread = threading.Thread(target=tls_server.serve_forever, daemon=True)
    http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    tls_thread.start()
    http_thread.start()
    try:
        tls_thread.join()
        http_thread.join()
    except KeyboardInterrupt:
        print("Stopping local demo websites.")
    finally:
        http_server.shutdown()
        tls_server.shutdown()
        http_server.server_close()
        tls_server.server_close()


if __name__ == "__main__":
    main()
