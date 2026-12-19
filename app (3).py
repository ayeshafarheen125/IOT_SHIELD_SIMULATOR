"""IoTShield - Secure IoT Device Communication & Intrusion Detection (educational simulation)."""
import json, os, sqlite3, time, uuid
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from fpdf import FPDF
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
ICONS = {"Smart Lock": "🔒", "Smart Light": "💡", "Camera": "📷", "Sensor": "🌡️"}
st.markdown("""<style>
#MainMenu, footer {visibility:hidden;}
.stApp {background: radial-gradient(circle at 15% 0%, #12264a 0%, #0B1220 45%);}
[data-testid="stSidebar"] {background:#0a1628; border-right:1px solid #1f2d46;}
.hero {background:linear-gradient(120deg,#0e7490,#1d4ed8,#7c3aed); background-size:200% 200%; animation:flow 8s ease infinite;
       padding:1.5rem 1.8rem; border-radius:16px; margin-bottom:1rem; box-shadow:0 10px 30px rgba(29,78,216,.25);}
.hero h1 {margin:0; font-size:1.8rem; color:#fff;} .hero p {margin:.3rem 0 0; color:#dbeafe;}
@keyframes flow {0%{background-position:0% 50%} 50%{background-position:100% 50%} 100%{background-position:0% 50%}}
.banner {padding:.85rem 1.2rem; border-radius:12px; margin-bottom:1rem; font-weight:600;}
.safe {background:rgba(34,197,94,.12); border:1px solid #22c55e; color:#86efac;}
.threat {background:rgba(239,68,68,.18); border:1px solid #ef4444; color:#fecaca; animation:pulse 1.2s infinite;}
@keyframes pulse {0%{box-shadow:0 0 0 0 rgba(239,68,68,.6)} 100%{box-shadow:0 0 0 14px rgba(239,68,68,0)}}
[data-testid="stMetric"] {background:linear-gradient(145deg,#14213a,#0f1a30); border:1px solid #23355a; border-left:4px solid #22d3ee;
                          padding:14px 18px; border-radius:12px;}
.dev {background:#111B2E; border:1px solid #23355a; border-radius:14px; padding:14px; text-align:center; margin-bottom:.6rem;}
.dev .ic {font-size:2rem;} .dev b {display:block; margin-top:.2rem;} .dev small {color:#94a3b8;}
.pill {display:inline-block; padding:2px 10px; border-radius:99px; font-size:.75rem; font-weight:600; margin-top:.4rem;}
.Active {background:rgba(34,197,94,.2); color:#4ade80;} .Blocked {background:rgba(239,68,68,.2); color:#f87171;}
.Disabled {background:rgba(148,163,184,.2); color:#cbd5e1;}
.stButton>button {border-radius:10px; transition:transform .15s, box-shadow .15s;}
.stButton>button:hover {transform:translateY(-2px); box-shadow:0 6px 16px rgba(34,211,238,.25);}
</style>""", unsafe_allow_html=True)

def header(title, sub):
    st.markdown(f'<div class="hero"><h1>🛡️ {title}</h1><p>{sub}</p></div>', unsafe_allow_html=True)

@st.fragment(run_every="3s")
def threat_banner():
    """Refreshes itself every 3 s and warns when critical events happened recently."""
    rows = q("SELECT kind, device FROM events WHERE severity='Critical' AND ts>? ORDER BY ts DESC", (time.time() - 30,))
    if rows:
        kinds = ", ".join(sorted({r["kind"] for r in rows}))
        st.markdown(f'<div class="banner threat">🚨 ATTACK DETECTED - {len(rows)} critical event(s) in the last 30s '
                    f'({kinds}) · latest target: {rows[0]["device"]}</div>', unsafe_allow_html=True)
    else:
        st.markdown('<div class="banner safe">✅ All systems secure - no active threats detected</div>', unsafe_allow_html=True)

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
    st.subheader("Devices")
    cols = st.columns(4)
    for k, r in dev.iterrows():
        cols[k % 4].markdown(f'<div class="dev"><div class="ic">{ICONS.get(r["Type"], "📟")}</div><b>{r["Device ID"]}</b>'
                             f'<small>{r["Type"]}</small><br><span class="pill {r["Status"]}">{r["Status"]}</span></div>',
                             unsafe_allow_html=True)
    if ev.empty:
        st.info("No events yet. Send a command or launch an attack from the sidebar.")
        return
    recent = q("SELECT COUNT(*) n FROM events WHERE severity='Critical' AND ts>?", (time.time() - 300,))[0]["n"]
    level = "HIGH" if recent > 3 else "MEDIUM" if recent else "LOW"
    g, l, r = st.columns(3)
    g.plotly_chart(go.Figure(go.Indicator(mode="gauge+number", value=min(recent, 10), title={"text": f"Threat level: {level}"},
        gauge={"axis": {"range": [0, 10]}, "bar": {"color": "#22d3ee"},
               "steps": [{"range": [0, 1], "color": "#14532d"}, {"range": [1, 4], "color": "#854d0e"}, {"range": [4, 10], "color": "#7f1d1d"}]}))
        .update_layout(height=300, template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)"), width="stretch")
    rej = ev[ev["result"] == "Rejected"]["kind"].value_counts().reset_index()
    if not rej.empty:
        l.plotly_chart(px.bar(rej, x="kind", y="count", title="Threats by type", color="kind", template="plotly_dark")
                       .update_layout(showlegend=False, height=300, paper_bgcolor="rgba(0,0,0,0)"), width="stretch")
    r.plotly_chart(px.pie(ev, names="result", hole=0.55, title="Accepted vs rejected", template="plotly_dark",
                          color="result", color_discrete_map={"Accepted": "#22c55e", "Rejected": "#ef4444"})
                   .update_layout(height=300, paper_bgcolor="rgba(0,0,0,0)"), width="stretch")
    ev["when"] = pd.to_datetime(ev["time"])
    st.plotly_chart(px.histogram(ev, x="when", color="result", nbins=30, title="Activity timeline", template="plotly_dark",
                                 color_discrete_map={"Accepted": "#22c55e", "Rejected": "#ef4444"})
                    .update_layout(height=280, paper_bgcolor="rgba(0,0,0,0)", xaxis_title=None), width="stretch")
    st.subheader("Latest alerts")
    st.dataframe(ev[ev["severity"] == "Critical"].drop(columns="when").head(8), hide_index=True, width="stretch")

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

def run_attack(name, dev, cmd):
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
    return [receive(p) for p in packets]

def page_attacks():
    header("Attack Lab", "Simulate common attacks and watch the IDS respond in real time")
    devs = q("SELECT * FROM devices")
    if not devs:
        st.warning("Register a device first."); return
    chosen = st.selectbox("Target device", [d["id"] for d in devs])
    dev = next(d for d in devs if d["id"] == chosen)
    cmd = dev["perms"].split(",")[0]
    attacks = {
        "Unauthorized device": ("👤", "An unregistered device sends a command."),
        "Message tampering": ("✂️", "One byte of a valid packet is modified."),
        "Replay attack": ("🔁", "A valid packet is sent twice."),
        "Brute force": ("🔨", "Repeated packets signed with a wrong key."),
        "Request flooding": ("🌊", "Many valid requests in a few seconds.")}
    for col, (name, (icon, desc)) in zip(st.columns(len(attacks)), attacks.items()):
        with col.container(border=True):
            st.markdown(f"### {icon}"); st.markdown(f"**{name}**"); st.caption(desc)
            if st.button("Launch", key=name, width="stretch"):
                with st.spinner("Running attack..."):
                    st.session_state.result = (name, chosen, run_attack(name, dev, cmd))
                st.session_state.fresh = True
                st.rerun()  # refresh so the threat banner shows the new alert immediately
    if "result" not in st.session_state:
        return
    name, target, results = st.session_state.result
    if st.session_state.pop("fresh", False):
        st.toast(f"{name} detected on {target}!", icon="🚨")
    blocked = q("SELECT 1 FROM devices WHERE id=? AND blocked_until>?", (target, time.time()))
    st.error(f"🚨 **WARNING: {name.upper()} detected** targeting `{target}`. "
             f"{sum(not ok for ok, _ in results)} of {len(results)} packets rejected by the gateway."
             + (f" 🔒 Device automatically blocked for {BLOCK_SECS}s." if blocked else ""))
    for i, (ok, msg) in enumerate(results, 1):
        (st.success if ok else st.error)(f"Packet {i}: {'Accepted' if ok else 'Rejected'} - {msg}")

def make_pdf(ev):
    t = lambda x: str(x).encode("latin-1", "replace").decode("latin-1")
    pdf = FPDF(orientation="L"); pdf.add_page()
    pdf.set_font("Helvetica", "B", 20); pdf.cell(0, 10, "IoTShield Security Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"Generated {time.strftime('%Y-%m-%d %H:%M:%S')}  |  Information Security Lab", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3); pdf.set_font("Helvetica", "B", 12); pdf.cell(0, 8, "Summary", new_x="LMARGIN", new_y="NEXT"); pdf.set_font("Helvetica", "", 10)
    stats = [("Total events", len(ev)), ("Accepted packets", int((ev["result"] == "Accepted").sum())),
             ("Rejected packets", int((ev["result"] == "Rejected").sum())), ("Critical alerts", int((ev["severity"] == "Critical").sum()))]
    for k, v in stats + [(f"  - {a}", n) for a, n in ev[ev["result"] == "Rejected"]["kind"].value_counts().items()]:
        pdf.cell(0, 6, f"{k}: {v}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4); pdf.set_font("Helvetica", "B", 12); pdf.cell(0, 8, "Recent events (latest 60)", new_x="LMARGIN", new_y="NEXT")
    widths = [38, 30, 42, 24, 22, 101]
    pdf.set_fill_color(14, 116, 144); pdf.set_text_color(255); pdf.set_font("Helvetica", "B", 9)
    for w, h in zip(widths, ["Time", "Device", "Type", "Result", "Severity", "Detail"]):
        pdf.cell(w, 7, h, fill=True)
    pdf.ln(); pdf.set_text_color(0); pdf.set_font("Helvetica", "", 8)
    for _, r in ev.head(60).iterrows():
        pdf.set_text_color(185, 28, 28) if r["severity"] == "Critical" else pdf.set_text_color(0)
        for w, v in zip(widths, r[["time", "device", "kind", "result", "severity", "detail"]]):
            pdf.cell(w, 6, t(v)[:60], border="B")
        pdf.ln()
    return bytes(pdf.output())

def page_logs():
    header("Logs & Reports", "Review security events and export a report")
    ev = events_df()
    sev = st.multiselect("Severity", ["Info", "Warning", "Critical"], default=["Info", "Warning", "Critical"])
    view = ev[ev["severity"].isin(sev)]
    st.dataframe(view, hide_index=True, width="stretch")
    a, b, c, _ = st.columns([1.2, 1.2, 1, 2])
    a.download_button("📄 Download PDF", make_pdf(view), "iotshield_report.pdf", "application/pdf", type="primary")
    b.download_button("📊 Download CSV", view.to_csv(index=False), "iotshield_report.csv", "text/csv")
    if c.button("Clear logs"):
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
threat_banner()
PAGES[choice]()
