import sqlite3, time, threading, hmac, hashlib, json
import crypto_utils as cu

db = sqlite3.connect("iotshield.db", timeout=10, check_same_thread=False)
lock = threading.RLock()
db.executescript("""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, type TEXT, permissions TEXT,
    public_key BLOB, salt BLOB, pin_hash BLOB, active INTEGER DEFAULT 1,
    blocked_until REAL DEFAULT 0, failed INTEGER DEFAULT 0, denied INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(time TEXT, device TEXT, event TEXT, severity TEXT, detail TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS packets(packet_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS requests(device TEXT, time REAL);
CREATE TABLE IF NOT EXISTS admin(name TEXT PRIMARY KEY, salt BLOB, hash BLOB,
    failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0);
""")

def run(sql, args=()):
    with lock:
        rows = db.execute(sql, args).fetchall()
        db.commit()
        return rows

def chain(previous, row):
    """Keyed hash linking each event to the one before it."""
    data = json.dumps([previous, *row]).encode()
    return hmac.new(cu.master().encode(), data, hashlib.sha256).hexdigest()

def log(device, event, detail, severity="INFO"):
    row = (time.strftime("%Y-%m-%d %H:%M:%S"), device, event, severity, detail)
    with lock:
        db.execute("BEGIN IMMEDIATE")      # one writer at a time, across processes
        try:
            last = db.execute("SELECT hash FROM events ORDER BY rowid DESC LIMIT 1").fetchone()
            db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)", (*row, chain(last[0] if last else "", row)))
            db.commit()
        except BaseException:
            db.rollback()
            raise
    print(f"{'🚨 ALERT' if severity == 'ALERT' else '✅'} [{device}] {event}: {detail}", flush=True)

def verify_log():
    """Returns (True, count) or (False, number of the first entry that does not match)."""
    previous = ""
    rows = run("SELECT time,device,event,severity,detail,hash FROM events ORDER BY rowid")
    for number, (*row, stored) in enumerate(rows, 1):
        if not hmac.compare_digest(chain(previous, row), stored or ""):
            return False, number
        previous = stored
    return True, len(rows)
