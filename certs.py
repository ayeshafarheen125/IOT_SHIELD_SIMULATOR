"""Creates a private CA, broker and client certificates, and the Mosquitto config."""
import os, datetime, ipaddress, getpass
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU
from cryptography.hazmat.primitives import serialization as s, hashes
import crypto_utils as cu

HOST = os.environ.get("MQTT_HOST", "localhost")

def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def make(cn, key, ca_key, usage=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = usage is None
    b = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name("IoTShield-CA"))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca, None), True)
         .add_extension(x509.KeyUsage(True, False, not ca, False, False, ca, ca, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False))
    if usage:
        b = b.add_extension(x509.ExtendedKeyUsage([usage]), False)
    if usage == EKU.SERVER_AUTH:
        try:
            alt = x509.IPAddress(ipaddress.ip_address(HOST))
        except ValueError:
            alt = x509.DNSName(HOST)
        b = b.add_extension(x509.SubjectAlternativeName([alt]), False)
    with open(f"certs/{cn}.crt", "wb") as f:
        f.write(b.sign(ca_key, hashes.SHA256()).public_bytes(s.Encoding.PEM))

def setup():
    os.makedirs("certs", exist_ok=True)
    if not os.path.exists("certs/client.crt"):
        ca_key = cu.new_keys()
        cu.save_private(ca_key, "certs/ca.key", cu.master())
        make("IoTShield-CA", ca_key, ca_key)
        for cn, usage in [("broker", EKU.SERVER_AUTH), ("gateway", EKU.CLIENT_AUTH), ("client", EKU.CLIENT_AUTH)]:
            key = cu.new_keys()
            if cn == "broker":   # Mosquitto needs an unencrypted key; owner-only file permissions
                data = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
                with open(os.open("certs/broker.key", os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
                    f.write(data)
            else:
                cu.save_private(key, f"certs/{cn}.key", cu.master())
            make(cn, key, ca_key, usage)
    with open("acl.txt", "w") as f:
        f.write("user gateway\ntopic read iotshield/cmd\ntopic write iotshield/reply/#\n"
                "user client\ntopic write iotshield/cmd\ntopic read iotshield/reply/#\n")
    d = os.path.abspath("certs")
    with open("mosquitto.conf", "w") as f:
        f.write(f"user {getpass.getuser()}\nlistener 8883\ncafile {d}/IoTShield-CA.crt\n"
                f"certfile {d}/broker.crt\nkeyfile {d}/broker.key\nrequire_certificate true\n"
                f"use_identity_as_username true\ntls_version tlsv1.2\nacl_file {os.path.abspath('acl.txt')}\n")

if __name__ == "__main__":
    setup()
    print("Certificates and mosquitto.conf are ready.")
