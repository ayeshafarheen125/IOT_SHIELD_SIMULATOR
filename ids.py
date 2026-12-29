import os, time, smtplib, threading
from email.message import EmailMessage
from database import run, log

MAX_FAILED_LOGINS, MAX_DENIED, MAX_REQUESTS = 3, 3, 5
WINDOW, BLOCK_SECONDS = 30, 60

def send_alert(text):
    user, password = os.environ.get("ALERT_EMAIL"), os.environ.get("ALERT_PASSWORD")
    if not (user and password):
        return                      # alerts are off
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = "IoTShield alert", user, user
    msg.set_content(text)

    def deliver():
        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as server:
                server.login(user, password)
                server.send_message(msg)
            print("Email alert sent", flush=True)
        except OSError as e:
            print("Email alert failed:", type(e).__name__, flush=True)

    threading.Thread(target=deliver).start()

def block(device, reason):
    run("UPDATE devices SET blocked_until=?, failed=0, denied=0 WHERE id=?",
        (time.time() + BLOCK_SECONDS, device))
    log(device, "BLOCKED", f"{reason} ({BLOCK_SECONDS}s)", "ALERT")
    send_alert(f"{device} blocked: {reason}")

def count(device, column, limit, reason):
    """column is 'failed' or 'denied' (fixed names, never user input)."""
    run(f"UPDATE devices SET {column}={column}+1 WHERE id=?", (device,))
    if run(f"SELECT {column} FROM devices WHERE id=?", (device,))[0][0] >= limit:
        block(device, reason)

def too_many_requests(device):
    now = time.time()
    run("DELETE FROM requests WHERE time<?", (now - WINDOW,))
    run("INSERT INTO requests VALUES(?,?)", (device, now))
    if run("SELECT COUNT(*) FROM requests WHERE device=?", (device,))[0][0] > MAX_REQUESTS:
        block(device, "Excessive requests")
        return True
    return False
