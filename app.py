"""IoTShield - Secure IoT Device Communication & Intrusion Detection (educational simulation)."""
import json, os, sqlite3, time, uuid
import pandas as pd
import plotly.express as px
import streamlit as st
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

st.set_page_config(page_title="IoTShield", page_icon="🛡️", layout="wide")

# ---------------------------------------------------------------- settings
DB = "iotshield.db"
MAX_FAILS, FAIL_WINDOW = 3, 60      # brute-force rule: 3 bad signatures in 60 s
MAX_REQ, REQ_WINDOW = 5, 10         # flood rule: 5 requests in 10 s
BLOCK_SECS = 60                     # temporary block duration
TYPES = {"Smart Lock": ["LOCK", "UNLOCK"], "Smart Light": ["LIGHT_ON", "LIGHT_OFF"],
         "Camera": ["CAMERA_ON", "CAMERA_OFF"], "Sensor": ["READ_DATA"]}
COMMANDS = sorted({c for v in TYPES.values() for c in v})
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

# ---------------------------------------------------------------- styling
st.markdown("""<style>
#MainMenu, footer {visibility:hidden;}
.hero {background:linear-gradient(90deg,#0e7490,#1d4ed8); padding:1.3rem 1.6rem; border-radius:14px; margin-bottom:1.2rem;}
.hero h1 {margin:0; font-size:1.7rem; color:#fff;} .hero p {margin:.3rem 0 0; color:#dbeafe;}
[data-testid="stMetric"] {background:#111B2E; border:1px solid #1f2d46; padding:14px 18px; border-radius:12px;}
</style>""", unsafe_allow_html=True)

def header(title, sub):
    st.markdown(f'<div class="hero"><h1>🛡️ {title}</h1><p>{sub}</p></div>', unsafe_allow_html=True)

# ---------------------------------------------------------------- database
def q(sql, args=()):
    """Run a SQL query and return rows as dicts."""
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(sql, args).fetchall()]
    con.commit(); con.close()
    return rows

def new_key_pem():
    return rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

def pub_pem(priv_pem):
    k = serialization.load_pem_private_key(priv_pem.encode(), None).public_key()
    return k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

def add_device(did, dtype, perms):
    priv = new_key_pem()  # simulation only: a real device would keep its private key itself
    q("INSERT INTO devices VALUES (?,?,?,?,?,?,?)", (did, dtype, ",".join(perms), "active", 0, priv, pub_pem(priv)))

def init_db():
    q("CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, type TEXT, perms TEXT, status TEXT, blocked_until REAL, priv TEXT, pub TEXT)")
    q("CREATE TABLE IF NOT EXISTS events(ts REAL, device TEXT, kind TEXT, result TEXT, detail TEXT, severity TEXT)")
    q("CREATE TABLE IF NOT EXISTS seen(pid TEXT PRIMARY KEY)")
    if not q("SELECT 1 FROM devices"):  # demo devices on first run
        for did, t in [("LOCK-01", "Smart Lock"), ("LIGHT-01", "Smart Light"), ("CAM-01", "Camera")]:
            add_device(did, t, TYPES[t])

def log(device, kind, result, detail, severity):
    q("INSERT INTO events VALUES (?,?,?,?,?,?)", (time.time(), device, kind, result, detail, severity))

# ---------------------------------------------------------------- crypto + gateway
@st.cache_resource
def gateway_key():
    return rsa.generate_private_key(65537, 2048)

def fingerprint(did, pid, wrapped, nonce, ct):
    d = hashes.Hash(hashes.SHA256())
    for part in (did.encode(), pid.encode(), wrapped, nonce, ct):
        d.update(part)
    return d.finalize()

def build_packet(did, command, priv_pem):
    """Device side: AES-256-GCM encrypt -> RSA-OAEP wrap key -> SHA-256 fingerprint -> RSA-PSS sign."""
    pid, aes_key, nonce = str(uuid.uuid4()), AESGCM.generate_key(256), os.urandom(12)
    ct = AESGCM(aes_key).encrypt(nonce, json.dumps({"cmd": command, "ts": time.time()}).encode(), did.encode())
    wrapped = gateway_key().public_key().encrypt(aes_key, OAEP)
    fp = fingerprint(did, pid, wrapped, nonce, ct)
    sig = serialization.load_pem_private_key(priv_pem.encode(), None).sign(fp, PSS, hashes.SHA256())
    return {"device_id": did, "packet_id": pid, "wrapped_key": wrapped.hex(), "nonce": nonce.hex(),
            "ciphertext": ct.hex(), "fingerprint": fp.hex(), "signature": sig.hex()}

def block(did):
    q("UPDATE devices SET blocked_until=? WHERE id=?", (time.time() + BLOCK_SECS, did))

def reject(did, kind, detail, sev="Warning"):
    log(did, kind, "Rejected", detail, sev)
    return False, detail

def receive(p):
    """Gateway side: run every security check in order and return (accepted, message)."""
    did, now = p["device_id"], time.time()
    dev = q("SELECT * FROM devices WHERE id=?", (did,))
    if not dev:                                                     # 1. identity
        return reject(did, "UNAUTHORIZED_DEVICE", "Device is not registered", "Critical")
    dev = dev[0]
    if dev["status"] == "disabled" or dev["blocked_until"] > now:   # 2. status
        return reject(did, "BLOCKED", "Device is disabled or temporarily blocked")
    n = q("SELECT COUNT(*) n FROM events WHERE device=? AND ts>? AND kind NOT IN ('BLOCKED','RATE_LIMIT','BRUTE_FORCE')",
          (did, now - REQ_WINDOW))[0]["n"]
    if n >= MAX_REQ:                                                # 3. IDS: excessive requests
        block(did)
        return reject(did, "RATE_LIMIT", f"More than {MAX_REQ} requests in {REQ_WINDOW}s - device blocked", "Critical")
    b = {k: bytes.fromhex(p[k]) for k in ("wrapped_key", "nonce", "ciphertext", "fingerprint", "signature")}
    if fingerprint(did, p["packet_id"], b["wrapped_key"], b["nonce"], b["ciphertext"]) != b["fingerprint"]:
        return reject(did, "TAMPERING", "SHA-256 fingerprint mismatch - packet was modified", "Critical")  # 4. integrity
    try:                                                            # 5. authentication
        serialization.load_pem_public_key(dev["pub"].encode()).verify(b["signature"], b["fingerprint"], PSS, hashes.SHA256())
    except InvalidSignature:
        res = reject(did, "AUTH_FAIL", "Invalid RSA-PSS signature")
        fails = q("SELECT COUNT(*) n FROM events WHERE device=? AND kind='AUTH_FAIL' AND ts>?", (did, now - FAIL_WINDOW))[0]["n"]
        if fails >= MAX_FAILS:                                      # IDS: brute force
            block(did)
            log(did, "BRUTE_FORCE", "Rejected", f"{fails} failed authentications - device blocked", "Critical")
        return res
    try:                                                            # 6. decrypt + AES-GCM integrity
        key = gateway_key().decrypt(b["wrapped_key"], OAEP)
        cmd = json.loads(AESGCM(key).decrypt(b["nonce"], b["ciphertext"], did.encode()))["cmd"]
    except Exception:
        return reject(did, "TAMPERING", "AES-GCM authentication failed", "Critical")
    if q("SELECT 1 FROM seen WHERE pid=?", (p["packet_id"],)):      # 7. replay protection
        return reject(did, "REPLAY", "Packet ID already used - replay attack", "Critical")
    if cmd not in dev["perms"].split(","):                          # 8. access control
        return reject(did, "DENIED", f"Command {cmd} is not permitted for this device")
    q("INSERT INTO seen VALUES (?)", (p["packet_id"],))
    log(did, "OK", "Accepted", f"Command {cmd} executed", "Info")
    return True, f"Command {cmd} executed"

# ---------------------------------------------------------------- data helpers
def devices_df():
    df = pd.DataFrame(q("SELECT id, type, perms, status, blocked_until FROM devices"))
    if df.empty:
        return df
    df["status"] = [("Disabled" if s == "disabled" else "Blocked" if b > time.time() else "Active")
                    for s, b in zip(df["status"], df["blocked_until"])]
    return df.rename(columns={"id": "Device ID", "type": "Type", "perms": "Permissions", "status": "Status"}).drop(columns="blocked_until")

def events_df():
    df = pd.DataFrame(q("SELECT * FROM events ORDER BY ts DESC"), columns=["ts", "device", "kind", "result", "detail", "severity"])
    df["time"] = pd.to_datetime(df["ts"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
    return df[["time", "device", "kind", "result", "severity", "detail"]]

# ---------------------------------------------------------------- pages
def page_dashboard():
    header("Security Dashboard", "Live overview of devices, traffic and detected threats")
    dev, ev = devices_df(), events_df()
    c = st.columns(4)
    c[0].metric("Registered devices", len(dev))
    c[1].metric("Blocked / disabled", int((dev["Status"] != "Active").sum()) if len(dev) else 0)
    c[2].metric("Accepted packets", int((ev["result"] == "Accepted").sum()))
    c[3].metric("Security alerts", int((ev["severity"] == "Critical").sum()))
    if ev.empty:
        st.info("No events yet. Send a command or run an attack from the sidebar.")
        return
    left, right = st.columns(2)
    rej = ev[ev["result"] == "Rejected"]["kind"].value_counts().reset_index()
    if not rej.empty:
        left.plotly_chart(px.bar(rej, x="kind", y="count", title="Threats by type", color="kind", template="plotly_dark")
                          .update_layout(showlegend=False, height=330), width="stretch")
    right.plotly_chart(px.pie(ev, names="result", hole=0.55, title="Accepted vs rejected", template="plotly_dark",
                              color="result", color_discrete_map={"Accepted": "#22c55e", "Rejected": "#ef4444"})
                       .update_layout(height=330), width="stretch")
    st.subheader("Latest alerts")
    st.dataframe(ev[ev["severity"] == "Critical"].head(8), hide_index=True, width="stretch")

def page_devices():
    header("Device Management", "Register, enable, disable and unblock simulated IoT devices")
    with st.container(border=True):
        st.subheader("Register new device")
        a, b = st.columns(2)
        did = a.text_input("Device ID", placeholder="e.g. LOCK-02")
        dtype = b.selectbox("Device type", list(TYPES))
        perms = st.multiselect("Allowed commands", COMMANDS, default=TYPES[dtype], key=f"perms_{dtype}")
        if st.button("Register device", type="primary"):
            if not did.strip() or not perms:
                st.error("Enter a device ID and select at least one command.")
            else:
                try:
                    add_device(did.strip(), dtype, perms)
                    st.success(f"{did} registered. RSA key pair generated.")
                except sqlite3.IntegrityError:
                    st.error("That device ID already exists.")
    st.subheader("Registered devices")
    df = devices_df()
    st.dataframe(df, hide_index=True, width="stretch")
    if df.empty:
        return
    target = st.selectbox("Manage device", df["Device ID"])
    c = st.columns(4)
    if c[0].button("Enable", width="stretch"):
        q("UPDATE devices SET status='active' WHERE id=?", (target,)); st.rerun()
    if c[1].button("Disable", width="stretch"):
        q("UPDATE devices SET status='disabled' WHERE id=?", (target,)); st.rerun()
    if c[2].button("Unblock", width="stretch"):
        q("UPDATE devices SET blocked_until=0 WHERE id=?", (target,)); st.rerun()
    if c[3].button("Delete", width="stretch"):
        q("DELETE FROM devices WHERE id=?", (target,)); st.rerun()

def page_send():
    header("Send Secure Command", "A device encrypts and signs a command; the gateway verifies it")
    devs = q("SELECT * FROM devices")
    if not devs:
        st.warning("Register a device first."); return
    chosen = st.selectbox("Device", [d["id"] for d in devs])
    dev = next(d for d in devs if d["id"] == chosen)
    cmd = st.selectbox("Command", COMMANDS, index=COMMANDS.index(dev["perms"].split(",")[0]), key=f"cmd_{chosen}", help="Commands outside the device's permissions are denied by the gateway.")
    if st.button("Send secure packet", type="primary"):
        packet = build_packet(dev["id"], cmd, dev["priv"])
        ok, msg = receive(packet)
        (st.success if ok else st.error)(("✅ Accepted: " if ok else "🚫 Rejected: ") + msg)
        with st.expander("Inspect the packet sent over the network"):
            st.json({k: (v if k in ("device_id", "packet_id") else v[:48] + "…") for k, v in packet.items()})

def page_attacks():
    header("Attack Lab", "Simulate common attacks and watch the IDS respond")
    devs = q("SELECT * FROM devices")
    if not devs:
        st.warning("Register a device first."); return
    chosen = st.selectbox("Target device", [d["id"] for d in devs])
    dev = next(d for d in devs if d["id"] == chosen)
    cmd = dev["perms"].split(",")[0]
    attacks = {
        "Unauthorized device": "An unregistered device sends a command.",
        "Message tampering": "One byte of a valid packet is modified.",
        "Replay attack": "A valid packet is sent twice.",
        "Brute force": "Repeated packets signed with a wrong key.",
        "Request flooding": "Many valid requests in a few seconds."}
    cols = st.columns(len(attacks))
    for col, (name, desc) in zip(cols, attacks.items()):
        with col.container(border=True):
            st.markdown(f"**{name}**"); st.caption(desc)
            if st.button("Launch", key=name, width="stretch"):
                st.session_state.attack = name
    name = st.session_state.get("attack")
    if not name:
        return
    with st.spinner("Running attack..."):
        good = lambda: build_packet(dev["id"], cmd, dev["priv"])
        if name == "Unauthorized device":
            packets = [build_packet("ROGUE-99", cmd, new_key_pem())]
        elif name == "Message tampering":
            p = good(); c = bytearray(bytes.fromhex(p["ciphertext"])); c[0] ^= 1; p["ciphertext"] = c.hex(); packets = [p]
        elif name == "Replay attack":
            p = good(); packets = [p, p]
        elif name == "Brute force":
            wrong = new_key_pem(); packets = [build_packet(dev["id"], cmd, wrong) for _ in range(MAX_FAILS + 1)]
        else:
            packets = [good() for _ in range(MAX_REQ + 2)]
        results = [receive(p) for p in packets]
    st.subheader(f"Result: {name}")
    for i, (ok, msg) in enumerate(results, 1):
        (st.success if ok else st.error)(f"Packet {i}: {'Accepted' if ok else 'Rejected'} - {msg}")
    st.session_state.attack = None

def page_logs():
    header("Logs & Reports", "Review security events and export a report")
    ev = events_df()
    sev = st.multiselect("Severity", ["Info", "Warning", "Critical"], default=["Info", "Warning", "Critical"])
    view = ev[ev["severity"].isin(sev)]
    st.dataframe(view, hide_index=True, width="stretch")
    a, b, _ = st.columns([1, 1, 3])
    a.download_button("Download CSV report", view.to_csv(index=False), "iotshield_report.csv", "text/csv", type="primary")
    if b.button("Clear logs"):
        q("DELETE FROM events"); q("DELETE FROM seen"); st.rerun()

# ---------------------------------------------------------------- app
init_db()
PAGES = {"📊 Dashboard": page_dashboard, "📟 Devices": page_devices, "🔐 Send Command": page_send,
         "⚔️ Attack Lab": page_attacks, "📜 Logs & Reports": page_logs}
with st.sidebar:
    st.title("🛡️ IoTShield")
    st.caption("Secure IoT Communication & Intrusion Detection")
    choice = st.radio("Navigation", list(PAGES), label_visibility="collapsed")
    st.divider()
    st.caption("**Crypto:** AES-256-GCM · RSA-OAEP · SHA-256 · RSA-PSS")
    st.caption(f"**IDS rules:** {MAX_FAILS} failed auths/{FAIL_WINDOW}s · {MAX_REQ} requests/{REQ_WINDOW}s · block {BLOCK_SECS}s")
    st.caption("Information Security Lab · BS (AI) 2025-2029")
PAGES[choice]()
