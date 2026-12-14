"""tls.py DIR NAME...: writes a throwaway CA (ca.pem) and, for each NAME, a
certificate signed by it (NAME.pem, NAME.key) into DIR. Bench containers
trust only ca.pem (SSL_CERT_FILE)."""
import datetime, os, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

out, names = sys.argv[1], sys.argv[2:]
now = datetime.datetime.now(datetime.timezone.utc)
pem = serialization.Encoding.PEM


def cn(n):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])


def build(subject, key, signer, san=None):
    b = (x509.CertificateBuilder().subject_name(cn(subject)).issuer_name(cn("portal bench CA"))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=san is None, path_length=None), critical=True))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    return b.sign(signer, hashes.SHA256())


ca_key = ec.generate_private_key(ec.SECP256R1())
ca = build("portal bench CA", ca_key, ca_key)
os.makedirs(out, exist_ok=True)
for name in names:
    key = ec.generate_private_key(ec.SECP256R1())
    with open(f"{out}/{name}.pem", "wb") as f:
        f.write(build(name, key, ca_key, name).public_bytes(pem))
    with open(f"{out}/{name}.key", "wb") as f:
        f.write(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
# Last, so other containers can wait for it.
with open(f"{out}/ca.pem", "wb") as f:
    f.write(ca.public_bytes(pem))
