"""Gateway service: run this as its own process."""
import json, uuid
import communication as com
import network

def main():
    key = com.gateway_key()

    def on_connect(c, userdata, flags, reason, properties):
        c.subscribe("iotshield/cmd", qos=1)
        print("Gateway listening over MQTT/TLS", flush=True)

    def on_message(c, userdata, msg):
        try:
            p = json.loads(msg.payload) if len(msg.payload) < 8192 else None
            result = com.receive(p, key)
        except Exception as e:     # one bad message must not stop the gateway
            print("Error:", type(e).__name__, flush=True)
            return
        try:
            reply_id = str(uuid.UUID(p["packet_id"]))
        except (TypeError, KeyError, ValueError, AttributeError):
            return
        c.publish(f"iotshield/reply/{reply_id}", result, qos=1)

    c = network.client("gateway")
    c.on_connect, c.on_message = on_connect, on_message
    c.connect(network.HOST, network.PORT)
    c.loop_forever()

if __name__ == "__main__":
    main()
