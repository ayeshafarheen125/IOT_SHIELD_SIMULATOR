"""Administrator login with lockout."""
import os, time, hmac
from database import run, log
import crypto_utils as cu

MIN_LENGTH, MAX_TRIES, LOCK_SECONDS = 10, 5, 300

def exists():
    return bool(run("SELECT 1 FROM admin"))

def create(name, password):
    if exists():
        raise ValueError("An administrator already exists.")
    if not name or len(password) < MIN_LENGTH:
        raise ValueError(f"Enter a name and a password of {MIN_LENGTH}+ characters.")
    salt = os.urandom(16)
    run("INSERT INTO admin(name,salt,hash) VALUES(?,?,?)", (name, salt, cu.hash_secret(password, salt)))
    log("ADMIN", "ADMIN_CREATED", name)

def check(name, password):
    rows = run("SELECT salt,hash,locked_until FROM admin WHERE name=?", (name,))
    if not rows:
        log("ADMIN", "ADMIN_LOGIN_FAILED", "unknown user", "ALERT")
        return False
    salt, stored, locked_until = rows[0]
    if locked_until > time.time():
        log("ADMIN", "ADMIN_LOCKED", "attempt during lockout", "ALERT")
        return False
    if hmac.compare_digest(cu.hash_secret(password, salt), stored):
        run("UPDATE admin SET failed=0 WHERE name=?", (name,))
        log("ADMIN", "ADMIN_LOGIN", name)
        return True
    run("UPDATE admin SET failed=failed+1 WHERE name=?", (name,))
    if run("SELECT failed FROM admin WHERE name=?", (name,))[0][0] >= MAX_TRIES:
        run("UPDATE admin SET failed=0, locked_until=? WHERE name=?", (time.time() + LOCK_SECONDS, name))
    log("ADMIN", "ADMIN_LOGIN_FAILED", "wrong password", "ALERT")
    return False
