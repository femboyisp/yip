"""One-account, one-name ACME test authority for run-netns-edge.sh only."""
import base64
import datetime as dt
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import secrets
import socket
import ssl
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

NAME = "first.test"
URL = "https://127.0.0.1:9443"
IDENTIFIER = {"type": "dns", "value": NAME}


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def decode(value):
    return base64.urlsafe_b64decode(value + "===")


def number(value):
    return int.from_bytes(decode(value), "big")


def check_name(obj):
    names = obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert list(names) == [x509.DNSName(NAME)]


def challenge(kind, token, thumbprint):
    """Verify the proof actually served, including the critical acmeIdentifier."""
    key_auth = f"{token}.{thumbprint}".encode()
    digest = hashlib.sha256(key_auth).digest()
    if kind == "http-01":
        conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=3)
        conn.request("GET", f"/.well-known/acme-challenge/{token}", headers={"Host": NAME})
        reply = conn.getresponse()
        assert reply.status == 200 and reply.read() == key_auth
        conn.close()
    elif kind == "tls-alpn-01":
        # This purpose-specific certificate is self-signed. Verify it against
        # the ACME proof below instead of the ordinary Web PKI trust store.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["acme-tls/1"])
        with socket.create_connection(("127.0.0.1", 443), timeout=3) as stream:
            with ctx.wrap_socket(stream, server_hostname=NAME) as tls:
                assert tls.selected_alpn_protocol() == "acme-tls/1"
                cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
                cert.verify_directly_issued_by(cert)
                check_name(cert)
                ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31"))
                assert ext.critical and ext.value.value == bytes([4, 32]) + digest
    else:
        assert kind == "dns-01"
        assert Path("txt").read_text() == f"_acme-challenge.{NAME} {encode(digest)}"


def issue(csr_der):
    csr = x509.load_der_x509_csr(csr_der)
    assert csr.is_signature_valid
    check_name(csr)
    ca = x509.load_pem_x509_certificate(Path("ca.pem").read_bytes())
    key = serialization.load_pem_private_key(Path("ca.key").read_bytes(), password=None)
    now = dt.datetime.now(dt.timezone.utc)
    leaf = (x509.CertificateBuilder()
            .serial_number(x509.random_serial_number())
            .issuer_name(ca.subject).subject_name(csr.subject).public_key(csr.public_key())
            .not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(hours=12))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(NAME)]), critical=True)
            .sign(key, hashes.SHA256()))
    return leaf.public_bytes(serialization.Encoding.PEM)


class Authority(http.server.BaseHTTPRequestHandler):
    nonces = set()
    token = secrets.token_urlsafe(24)
    order = {"status": "pending", "authorizations": [URL + "/authorization"],
             "finalize": URL + "/finalize"}

    def reply(self, data, status=200, location=None):
        pem = isinstance(data, bytes)
        body = data if pem else json.dumps(data).encode()
        self.send_response(status)
        nonce = secrets.token_urlsafe(24)
        self.nonces.add(nonce)
        self.send_header("Replay-Nonce", nonce)
        if location:
            self.send_header("Location", URL + location)
        self.send_header("Content-Type", "application/pem-certificate-chain" if pem else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        assert self.path == "/directory"
        self.reply({"newNonce": URL + "/nonce", "newAccount": URL + "/account",
                    "newOrder": URL + "/new-order"})

    def do_HEAD(self):
        assert self.path == "/nonce"
        self.reply(b"", 200)

    def verified_body(self):
        signed = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        head = json.loads(decode(signed["protected"]))
        self.nonces.remove(head["nonce"])
        assert head["url"] == URL + self.path and head["alg"] == "ES256"
        if self.path == "/account":
            key = head["jwk"]
            assert key["crv"] == "P-256" and key["kty"] == "EC"
            Authority.public = ec.EllipticCurvePublicNumbers(number(key["x"]), number(key["y"]),
                                                             ec.SECP256R1()).public_key()
            public_fields = {field: key[field] for field in ("crv", "kty", "x", "y")}
            canonical = json.dumps(public_fields, sort_keys=True, separators=(",", ":")).encode()
            Authority.thumbprint = encode(hashlib.sha256(canonical).digest())
        else:
            assert head["kid"] == URL + "/id"
        raw = decode(signed["signature"])
        signature = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        message = (signed["protected"] + "." + signed["payload"]).encode()
        self.public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return json.loads(decode(signed["payload"])) if signed["payload"] else {}

    def do_POST(self):
        body = self.verified_body()
        proof = {"type": self.kind, "url": URL + "/challenge", "token": self.token, "status": "pending"}
        if self.path == "/account":
            assert body["termsOfServiceAgreed"]
            self.reply({"status": "valid"}, 201, "/id")
        elif self.path == "/new-order":
            assert body["identifiers"] == [IDENTIFIER]
            self.reply(self.order, 201, "/order")
        elif self.path == "/authorization":
            self.reply({"status": "pending", "identifier": IDENTIFIER, "challenges": [proof]})
        elif self.path == "/challenge":
            challenge(self.kind, self.token, self.thumbprint)
            self.order["status"] = "ready"
            self.reply(dict(proof, status="valid"))
        elif self.path == "/order":
            self.reply(self.order)
        elif self.path == "/finalize":
            assert self.order["status"] == "ready"
            Authority.pem = issue(decode(body["csr"]))
            self.order.update(status="valid", certificate=URL + "/certificate")
            self.reply(self.order)
        elif self.path == "/certificate":
            self.reply(self.pem)
        else:
            self.send_error(404)


if __name__ == "__main__":
    if not __debug__ or not Path("ctrl.db").is_file():
        sys.exit("run via run-netns-edge.sh with assertions enabled")
    Authority.kind = sys.argv[1]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("chain.pem", "key.pem")
    with http.server.HTTPServer(("127.0.0.1", 9443), Authority) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
