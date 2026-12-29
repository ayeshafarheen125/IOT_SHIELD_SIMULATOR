"""Attack simulations, shared by the console and the dashboard."""
import communication as com, crypto_utils as cu, devices, ids, network

NAMES = ["Unknown device", "Tampering", "Replay", "Brute force", "Flooding", "Unauthorized command"]

def simulate(kind, device=None, pin=""):
    if kind == "Unknown device":
        return [network.send(com.create_packet("HACKER99", "UNLOCK", cu.new_keys()))]
    if kind == "Brute force":
        for i in range(ids.MAX_FAILED_LOGINS):
            com.login(device, f"wrong{i}")
        return [f"{ids.MAX_FAILED_LOGINS} wrong PINs tried; device blocked"]
    if not com.login(device, pin):
        return ["LOGIN_FAILED"]
    key = com.device_key(device, pin)
    command = devices.get(device)["permissions"].split(",")[0]
    packet = lambda c=command: com.create_packet(device, c, key)
    if kind == "Tampering":
        p = packet()
        p["ciphertext"] = p["ciphertext"][:-1] + ("0" if p["ciphertext"][-1] != "0" else "1")
        first = network.send(p)
        p["hash"] = cu.fingerprint(p)
        return [first, network.send(p)]
    if kind == "Replay":
        p = packet()
        return [network.send(p), network.send(p)]
    if kind == "Flooding":
        return [network.send(packet()) for _ in range(ids.MAX_REQUESTS + 1)]
    return [network.send(packet("FORMAT_DEVICE")) for _ in range(ids.MAX_DENIED)]
