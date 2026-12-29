"""MQTT over mutual TLS."""
import json, os, ssl, threading
import paho.mqtt.client as mqtt
import crypto_utils as cu

HOST, PORT = os.environ.get("MQTT_HOST", "localhost"), int(os.environ.get("MQTT_PORT", "8883"))

def client(role):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    c.tls_set("certs/IoTShield-CA.crt", f"certs/{role}.crt", f"certs/{role}.key",
              tls_version=ssl.PROTOCOL_TLS_CLIENT, keyfile_password=cu.master())
    return c

def send(packet, timeout=8):
    """Publish one packet and wait for the gateway's answer."""
    reply, done = [], threading.Event()
    topic = f"iotshield/reply/{packet['packet_id']}"
    c = client("client")
    c.on_connect = lambda c, *a: c.subscribe(topic, qos=1)
    c.on_subscribe = lambda c, *a: c.publish("iotshield/cmd", json.dumps(packet), qos=1)

    def on_message(c, userdata, msg):
        reply.append(msg.payload.decode())
        done.set()

    c.on_message = on_message
    try:
        c.connect(HOST, PORT)
        c.loop_start()
        done.wait(timeout)
    except OSError as e:
        return f"NETWORK_ERROR: {e}"
    finally:
        c.disconnect()
        c.loop_stop()
    return reply[0] if reply else "NO_REPLY (is the broker and gateway running?)"
