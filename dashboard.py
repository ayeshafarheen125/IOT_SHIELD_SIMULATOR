import time
import plotly.express as px
import streamlit as st
import auth, database, devices, reports, attacks, network
import communication as com

TIMEOUT = 600
st.set_page_config(page_title="IoTShield", page_icon="🛡️", layout="wide")
st.title("🛡️ IoTShield Security Dashboard")
s = st.session_state

if time.time() - s.get("seen", 0) > TIMEOUT:
    s.pop("admin", None)
if "admin" not in s:
    if not auth.exists():
        st.error("No administrator yet. Run: python setup_admin.py")
        st.stop()
    with st.form("login"):
        user, password = st.text_input("Username"), st.text_input("Password", type="password")
        if st.form_submit_button("Log in"):
            if auth.check(user, password):
                s.admin, s.seen = user, time.time()
                st.rerun()
            st.error("Login failed. Five wrong passwords lock the account for 5 minutes.")
    st.stop()
s.seen = time.time()
if st.sidebar.button("Log out"):
    s.clear()
    st.rerun()
st.sidebar.caption(f"Signed in as {s.admin}")

overview, manage, send, attack, export = st.tabs(["Overview", "Devices", "Send command", "Attack lab", "Reports"])
dev = devices.table()
ids_list = list(dev.id)

@st.fragment(run_every="3s" if st.sidebar.toggle("Live refresh", True) else None)
def live():
    if time.time() - s.seen > TIMEOUT:     # auto-refresh does not count as activity
        st.rerun()
    df, dev = reports.events(), devices.table()
    intact, number = database.verify_log()
    if intact:
        st.success(f"Log integrity verified: {number} events")
    else:
        st.error(f"LOG TAMPERING DETECTED at event number {number}")
    alerts = df[df.severity == "ALERT"]
    a, b, c, d = st.columns(4)
    a.metric("Devices", len(dev))
    b.metric("Events", len(df))
    c.metric("Alerts", len(alerts))
    d.metric("Blocked now", int((dev.status == "BLOCKED").sum()))
    if df.empty:
        return
    left, right = st.columns(2)
    if len(alerts):
        counts = alerts.event.value_counts().reset_index()
        left.plotly_chart(px.bar(counts, x="count", y="event", orientation="h", title="Alerts by type"))
    right.plotly_chart(px.pie(df, names="severity", hole=0.5, title="Events by severity",
                              color="severity", color_discrete_map={"ALERT": "#d62728", "INFO": "#2ca02c"}))
    timeline = df.assign(minute=df.time.str[:16]).groupby(["minute", "severity"]).size().reset_index(name="events")
    st.plotly_chart(px.line(timeline, x="minute", y="events", color="severity", markers=True, title="Activity over time"))

    st.subheader("Search and filter events")
    f1, f2, f3, f4 = st.columns(4)
    query = f1.text_input("Search text").strip()
    who = f2.multiselect("Device", sorted(df.device.unique()))
    level = f3.multiselect("Severity", ["ALERT", "INFO"])
    day = f4.selectbox("Date", ["All", *sorted(df.time.str[:10].unique(), reverse=True)])
    shown = df
    if query:
        text = shown.device + " " + shown.event + " " + shown.detail
        shown = shown[text.str.contains(query, case=False, regex=False)]
    if who:
        shown = shown[shown.device.isin(who)]
    if level:
        shown = shown[shown.severity.isin(level)]
    if day != "All":
        shown = shown[shown.time.str.startswith(day)]
    st.caption(f"{len(shown)} matching events")
    st.dataframe(shown.iloc[::-1], hide_index=True)

with overview:
    live()

with manage:
    st.dataframe(dev, hide_index=True)
    with st.form("register", clear_on_submit=True):
        new_id = st.text_input("New device ID").strip().upper()
        kind = st.selectbox("Type", list(devices.TYPES))
        pin = st.text_input("PIN (4+ characters)", type="password")
        if st.form_submit_button("Register"):
            if devices.register(new_id, kind, pin):
                st.rerun()
            st.error("Invalid details or the ID already exists.")
    if ids_list:
        target = st.selectbox("Manage device", ids_list)
        x, y, z = st.columns(3)
        for col, label, action in [(x, "Enable", lambda: devices.set_active(target, 1)),
                                   (y, "Disable", lambda: devices.set_active(target, 0)),
                                   (z, "Unblock", lambda: devices.unblock(target))]:
            if col.button(label):
                action()
                st.rerun()
        with st.form("permissions"):
            perms = st.text_input("Allowed commands (comma separated)")
            if st.form_submit_button("Save permissions") and perms:
                devices.set_permissions(target, perms)
                st.rerun()

with send:
    if ids_list:
        with st.form("send"):
            device = st.selectbox("Device", ids_list)
            pin = st.text_input("Device PIN", type="password")
            command = st.text_input("Command", placeholder="UNLOCK").strip().upper()
            if st.form_submit_button("Send over MQTT/TLS"):
                if com.login(device, pin):
                    result = network.send(com.create_packet(device, command, com.device_key(device, pin)))
                    (st.success if result == "COMMAND_OK" else st.error)(result)
                else:
                    st.error("Login refused.")

with attack:
    if ids_list:
        with st.form("attack"):
            kind = st.selectbox("Attack", attacks.NAMES)
            device = st.selectbox("Target device", ids_list)
            pin = st.text_input("Device PIN (not needed for unknown device or brute force)", type="password")
            if st.form_submit_button("Run simulation"):
                st.code("\n".join(attacks.simulate(kind, device, pin)))

with export:
    if st.button("Create CSV and PDF"):
        for path in reports.export():
            with open(path, "rb") as f:
                st.download_button(f"Download {path}", f.read(), file_name=path)
