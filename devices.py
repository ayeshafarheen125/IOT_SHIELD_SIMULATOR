import os, time
import pandas as pd
from database import db, run, log
import crypto_utils as cu

TYPES = {"lock": "LOCK,UNLOCK", "light": "LIGHT_ON,LIGHT_OFF",
         "camera": "CAMERA_ON,CAMERA_OFF", "sensor": "READ_SENSOR"}
os.makedirs("keys", exist_ok=True)

def get(device_id):
    rows = run("SELECT type,permissions,public_key,salt,pin_hash,active,blocked_until "
               "FROM devices WHERE id=?", (device_id,))
    if rows:
        names = "type permissions public_key salt pin_hash active blocked_until".split()
        return dict(zip(names, rows[0]))

def key_password(device_id, pin):
    return f"{cu.master()}:{device_id}:{pin}"

def register(device_id, kind, pin):
    if not (device_id.isascii() and device_id.isalnum()) or kind not in TYPES or len(pin) < 4:
        print("Invalid: ID must be letters/numbers, type from the list, PIN 4+ characters.")
        return False
    if get(device_id):
        print("That device ID already exists.")
        return False
    key, salt = cu.new_keys(), os.urandom(16)
    cu.save_private(key, f"keys/{device_id}.pem", key_password(device_id, pin))
    run("INSERT INTO devices(id,type,permissions,public_key,salt,pin_hash) VALUES(?,?,?,?,?,?)",
        (device_id, kind, TYPES[kind], cu.public_to_bytes(key), salt, cu.hash_secret(pin, salt)))
    log(device_id, "REGISTERED", f"type={kind}")
    return True

def table():
    df = pd.read_sql("SELECT id,type,permissions,active,blocked_until FROM devices", db)
    now = time.time()
    df["status"] = ["DISABLED" if not a else "BLOCKED" if b > now else "ACTIVE"
                    for a, b in zip(df.active, df.blocked_until)]
    return df[["id", "type", "permissions", "status"]]

def set_active(device_id, active):
    run("UPDATE devices SET active=? WHERE id=?", (active, device_id))
    log(device_id, "STATUS", "enabled" if active else "disabled")

def set_permissions(device_id, permissions):
    value = permissions.upper().replace(" ", "")
    run("UPDATE devices SET permissions=? WHERE id=?", (value, device_id))
    log(device_id, "PERMISSIONS", value)

def unblock(device_id):
    run("UPDATE devices SET blocked_until=0, failed=0, denied=0 WHERE id=?", (device_id,))
    run("DELETE FROM requests WHERE device=?", (device_id,))
    log(device_id, "UNBLOCKED", "by administrator")
