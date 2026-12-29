# IoTShield – Secure IoT Communication and Intrusion Detection

Virtual devices send encrypted, signed commands to a gateway over **MQTT with mutual TLS**.
Includes a **Streamlit + Plotly** dashboard, passphrase-encrypted private keys and an **administrator login**.

Also: live-refreshing charts, event search and filters, optional Gmail alerts
(set `ALERT_EMAIL` and `ALERT_PASSWORD`, an app password, before starting) and a tamper-evident event log.
The log check detects edited or deleted entries, but not removal of the newest ones, and not changes by someone who has the master secret.

## Run in Google Colab
Upload `IoTShield_Colab.ipynb` and run the cells from top to bottom.

## Run on Linux (Ubuntu)
```bash
sudo apt-get install mosquitto
pip install -r requirements.txt
export IOTSHIELD_MASTER='choose-a-long-secret'
python certs.py
python setup_admin.py
mosquitto -c mosquitto.conf      # terminal 1
python gateway.py                # terminal 2 (same IOTSHIELD_MASTER)
streamlit run dashboard.py --server.address 127.0.0.1   # terminal 3
```
Console version: `python main.py`. Demo: `python demo.py`.
Tests (with broker and gateway running, in a throwaway copy): `python test_network.py`.

## Security notes and limitations
- Device keys are encrypted with the master secret, device ID and PIN. Gateway, CA and client TLS keys use the master secret.
- The Mosquitto server key is unencrypted (owner-only permissions).
- Devices, gateway and dashboard share one database and folder. The traffic crosses a real TCP/TLS connection, but separate physical devices would need their own provisioning.
- All devices share one TLS client certificate; each still signs with its own RSA key.
- Detection uses fixed rules. This is a learning project, not for production.
- Never commit `keys/`, `certs/` or the database (`.gitignore` covers them).
