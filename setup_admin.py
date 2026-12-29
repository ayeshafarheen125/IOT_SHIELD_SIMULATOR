from getpass import getpass
import auth

if auth.exists():
    print("Administrator already exists.")
else:
    try:
        auth.create(input("Admin username: ").strip(), getpass("Admin password (10+ characters): "))
    except ValueError as e:
        print(e)
