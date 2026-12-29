"""Console version (administrator login required)."""
from getpass import getpass
import auth, devices, reports, attacks, network
import communication as com

def ask(text):
    return input(text).strip()

def pick():
    print(devices.table().to_string(index=False))
    name = ask("Device ID: ").upper()
    if devices.get(name):
        return name
    print("Device not found.")

def main():
    if not auth.exists():
        print("Run setup_admin.py first.")
        return
    if not auth.check(ask("Admin username: "), getpass("Admin password: ")):
        print("Login failed.")
        return
    while True:
        c = ask("\n1 Register  2 View  3 Manage  4 Send command  5 Attack  6 Export  0 Exit: ")
        if c == "0":
            break
        elif c == "1":
            devices.register(ask("New ID: ").upper(), ask("Type (lock/light/camera/sensor): ").lower(),
                             getpass("PIN: "))
        elif c == "2":
            print(devices.table().to_string(index=False))
        elif c == "3" and (name := pick()):
            a = ask("1 Enable  2 Disable  3 Permissions  4 Unblock: ")
            if a in ("1", "2"):
                devices.set_active(name, int(a == "1"))
            elif a == "3":
                devices.set_permissions(name, ask("Commands, comma separated: "))
            elif a == "4":
                devices.unblock(name)
        elif c == "4" and (name := pick()):
            pin = getpass("PIN: ")
            if com.login(name, pin):
                p = com.create_packet(name, ask("Command: ").upper(), com.device_key(name, pin))
                print(network.send(p))
        elif c == "5":
            for i, n in enumerate(attacks.NAMES, 1):
                print(i, n)
            a = ask("Attack: ")
            if a in list("123456"):
                kind = attacks.NAMES[int(a) - 1]
                name = None if a == "1" else pick()
                if a == "1" or name:
                    pin = getpass("PIN: ") if a in "2356" else ""
                    print(*attacks.simulate(kind, name, pin), sep="\n")
        elif c == "6":
            print("Saved:", *reports.export())

main()
