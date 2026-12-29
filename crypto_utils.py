import os, hashlib, json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def master():
    """Secret that unlocks the private keys. Never stored on disk."""
    secret = os.environ.get("IOTSHIELD_MASTER", "")
    if len(secret) < 12:
        raise SystemExit("Set IOTSHIELD_MASTER (12+ characters) first.")
    return secret

def new_keys():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def save_private(key, path, password):
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password.encode()))
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)

def load_private(path, password):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password.encode())

def public_to_bytes(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)

def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

def packet_bytes(p):
    fields = {k: v for k, v in p.items() if k not in ("hash", "signature")}
    return json.dumps(fields, sort_keys=True).encode()

def fingerprint(p):
    return hashlib.sha256(packet_bytes(p)).hexdigest()

def header(p):
    return f"{p['device']}|{p['packet_id']}|{p['time']}".encode()

def hash_secret(secret, salt):
    return hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, 600_000)
