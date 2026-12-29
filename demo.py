import devices, attacks, network
import communication as com

for name, kind, pin in [("LOCK01", "lock", "1234"), ("LIGHT01", "light", "5678")]:
    if not devices.get(name):
        devices.register(name, kind, pin)

p = com.create_packet("LOCK01", "UNLOCK", com.device_key("LOCK01", "1234"))
print("Valid command :", network.send(p))
print("Replayed      :", network.send(p))
print("Unknown device:", attacks.simulate("Unknown device"))
print("Tampering     :", attacks.simulate("Tampering", "LIGHT01", "5678"))
