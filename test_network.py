"""End-to-end test through a running broker and gateway (run in a fresh folder)."""
import os, devices, attacks, network
import communication as com

def expect(label, got, want):
    print(("PASS" if got == want else "FAIL"), label, got)
    assert got == want

pin = "4821"
for name in ["T1", "T2", "T3", "T4"]:
    if not devices.get(name):
        devices.register(name, "lock", pin)
    devices.unblock(name)
send = lambda d, c: network.send(com.create_packet(d, c, com.device_key(d, pin)))
expect("valid command", send("T1", "UNLOCK"), "COMMAND_OK")
expect("unknown device", attacks.simulate("Unknown device")[0], "UNKNOWN_DEVICE")
expect("tampering", attacks.simulate("Tampering", "T1", pin), ["TAMPERING", "BAD_SIGNATURE"])
expect("replay", attacks.simulate("Replay", "T2", pin), ["COMMAND_OK", "REPLAY"])
expect("flooding", attacks.simulate("Flooding", "T3", pin)[-1], "BLOCKED")
expect("unauthorized", attacks.simulate("Unauthorized command", "T4", pin), ["UNAUTHORIZED_COMMAND"] * 3)
devices.unblock("T4")
attacks.simulate("Brute force", "T4")
expect("brute force", send("T4", "UNLOCK"), "BLOCKED_DEVICE")
print("All network tests passed.")
