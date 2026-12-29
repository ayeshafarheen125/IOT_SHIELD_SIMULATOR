"""Device side (login, packet creation) and gateway side (checks)."""
import os, time, uuid, hmac
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from database import run, log
import crypto_utils as cu
import devices, ids

GATEWAY_PRIVATE, GATEWAY_PUBLIC = "keys/gateway.pem", "keys/gateway_pub.pem"
FIELDS = {"device", "packet_id", "time", "nonce", "ciphertext", "enc_key", "hash", "signature"}

def gateway_key():
    """Created once, stored encrypted, reused after restarts."""
    if not os.path.exists(GATEWAY_PRIVATE):
        key = cu.new_keys()
        cu.save_private(key, GATEWAY_PRIVATE, cu.master())
        with open(GATEWAY_PUBLIC, "wb") as f:
            f.write(cu.public_to_bytes(key))
    return cu.load_private(GATEWAY_PRIVATE, cu.master())

def login(device_id, pin):
    d = devices.get(device_id)
    if not d:
        log(device_id, "UNKNOWN_DEVICE", "login rejected", "ALERT")
    elif not d["active"] or d["blocked_until"] > time.time():
        log(device_id, "LOGIN_REFUSED", "device is disabled or blocked", "ALERT")
    elif not hmac.compare_digest(cu.hash_secret(pin, d["salt"]), d["pin_hash"]):
        log(device_id, "LOGIN_FAILED", "wrong PIN", "ALERT")
        ids.count(device_id, "failed", ids.MAX_FAILED_LOGINS, "Brute-force attempt")
    else:
        run("UPDATE devices SET failed=0 WHERE id=?", (device_id,))
        return True
    return False

def device_key(device_id, pin):
    return cu.load_private(f"keys/{device_id}.pem", devices.key_password(device_id, pin))

def create_packet(device_id, command, private_key):
    with open(GATEWAY_PUBLIC, "rb") as f:
        gateway = serialization.load_pem_public_key(f.read())
    p = {"device": device_id, "packet_id": str(uuid.uuid4()), "time": time.time()}
    aes_key, nonce = cu.AESGCM.generate_key(bit_length=256), os.urandom(12)
    p["nonce"] = nonce.hex()
    p["ciphertext"] = cu.AESGCM(aes_key).encrypt(nonce, command.encode(), cu.header(p)).hex()
    p["enc_key"] = gateway.encrypt(aes_key, cu.oaep()).hex()
    p["hash"] = cu.fingerprint(p)
    p["signature"] = private_key.sign(cu.packet_bytes(p), cu.pss(), cu.hashes.SHA256()).hex()
    return p

def receive(p, key):
    """Gateway checks. Returns the result name; COMMAND_OK means executed."""
    valid = (isinstance(p, dict) and set(p) == FIELDS and isinstance(p["time"], float)
             and all(isinstance(p[k], str) for k in FIELDS - {"time"}))
    if not valid:
        log("?", "MALFORMED", "packet rejected", "ALERT")
        return "MALFORMED"
    name = p["device"][:32]

    def reject(event, detail):
        log(name, event, detail, "ALERT")
        return event

    d = devices.get(name)
    if not d:
        return reject("UNKNOWN_DEVICE", "not registered")
    if not d["active"]:
        return reject("DISABLED_DEVICE", "packet rejected")
    if d["blocked_until"] > time.time():
        return reject("BLOCKED_DEVICE", "packet rejected")
    if cu.fingerprint(p) != p["hash"]:
        return reject("TAMPERING", "SHA-256 fingerprint mismatch")
    try:
        public = serialization.load_pem_public_key(d["public_key"])
        public.verify(bytes.fromhex(p["signature"]), cu.packet_bytes(p), cu.pss(), cu.hashes.SHA256())
    except (InvalidSignature, ValueError):
        return reject("BAD_SIGNATURE", "RSA-PSS verification failed")
    if run("SELECT 1 FROM packets WHERE packet_id=?", (p["packet_id"],)):
        return reject("REPLAY", "packet ID already accepted")
    if not abs(time.time() - p["time"]) <= 60:
        return reject("EXPIRED", "packet is too old")
    if ids.too_many_requests(name):   # signed packets only, so fakes cannot block a device
        return "BLOCKED"
    try:
        aes_key = key.decrypt(bytes.fromhex(p["enc_key"]), cu.oaep())
        command = cu.AESGCM(aes_key).decrypt(bytes.fromhex(p["nonce"]),
                    bytes.fromhex(p["ciphertext"]), cu.header(p)).decode()
    except (ValueError, InvalidTag):
        return reject("DECRYPT_FAILED", "AES-GCM or RSA-OAEP check failed")
    run("INSERT INTO packets VALUES(?)", (p["packet_id"],))
    if command not in d["permissions"].split(","):
        reject("UNAUTHORIZED_COMMAND", command)
        ids.count(name, "denied", ids.MAX_DENIED, "Repeated unauthorized commands")
        return "UNAUTHORIZED_COMMAND"
    log(name, "COMMAND_OK", command)
    return "COMMAND_OK"
