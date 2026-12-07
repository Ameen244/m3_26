"""Local demo CA, certificate validation and encrypted private-key storage."""
import os, stat, getpass
from pathlib import Path
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from network import say

PKI = "pki"
_KEY_PASSWORD = None

def key_password():
    global _KEY_PASSWORD
    if _KEY_PASSWORD is None:
        value = os.environ.get("BANK_KEY_PASSWORD") or getpass.getpass("Private-key passphrase: ")
        if len(value) < 12:
            raise ValueError("Passphrase must be at least 12 characters")
        _KEY_PASSWORD = value.encode()
    return _KEY_PASSWORD

def restrict(path, mode):
    try:
        os.chmod(path, mode)
    except OSError:
        say(f"WARNING: Could not restrict permissions for {path}")

def load_priv(name):
    return serialization.load_pem_private_key(Path(PKI, f"{name}_priv.pem").read_bytes(), key_password())

def make_cert(key, ca_key, ca_name, common_name, days, is_ca=False):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                    key_encipherment=not is_ca, data_encipherment=False, key_agreement=False,
                    key_cert_sign=is_ca, crl_sign=is_ca, encipher_only=None, decipher_only=None), critical=True))
    if not is_ca:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
    return builder.sign(ca_key, hashes.SHA256())

def setup_keys_once():
    folder, trust = Path(PKI), Path(PKI, "truststore")
    trust.mkdir(parents=True, exist_ok=True)
    names = ("ca", "server", "client_A", "mallory")
    required = [folder / f"{n}_priv.pem" for n in names] + [folder / "ca_root.pem", folder / "server_cert.pem", trust / "client_A.pem"]
    if all(p.exists() for p in required):
        return
    if any(p.exists() for p in required):
        raise RuntimeError("Incomplete PKI; restore missing files rather than replacing keys")
    password = key_password()
    restrict(folder, stat.S_IRWXU)
    restrict(trust, stat.S_IRWXU)
    keys = {n: rsa.generate_private_key(public_exponent=65537, key_size=3072 if n == "ca" else 2048) for n in names}
    for name, key in keys.items():
        path = folder / f"{name}_priv.pem"
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(password)))
        restrict(path, stat.S_IRUSR | stat.S_IWUSR)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bank Demo Root CA")])
    ca = make_cert(keys["ca"], keys["ca"], ca_name, "Bank Demo Root CA", 3650, True)
    server = make_cert(keys["server"], keys["ca"], ca_name, "localhost", 825)
    for filename, cert in (("ca_root.pem", ca), ("server_cert.pem", server)):
        (folder / filename).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (trust / "client_A.pem").write_bytes(keys["client_A"].public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

def validate_server_certificate(cert_bytes=None):
    root = x509.load_pem_x509_certificate(Path(PKI, "ca_root.pem").read_bytes())
    cert = x509.load_pem_x509_certificate(cert_bytes if cert_bytes is not None else
                                         Path(PKI, "server_cert.pem").read_bytes())
    now = datetime.now(timezone.utc)
    for item in (root, cert):
        if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
            raise ValueError("Certificate outside validity period")
    if root.issuer != root.subject or cert.issuer != root.subject:
        raise ValueError("Untrusted certificate issuer")
    if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Trusted root is not a CA")
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("Server certificate must not be a CA")
    ca_key = root.public_key()
    for item in (root, cert):
        ca_key.verify(item.signature, item.tbs_certificate_bytes,
                      padding.PKCS1v15(), item.signature_hash_algorithm)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if "localhost" not in san.get_values_for_type(x509.DNSName):
        raise ValueError("Server certificate hostname mismatch")
    say("Server certificate validated against the trusted CA root.")
    return cert.public_key()

def load_truststore():
    return {path.stem: serialization.load_pem_public_key(path.read_bytes())
            for path in Path(PKI, "truststore").glob("*.pem")}
