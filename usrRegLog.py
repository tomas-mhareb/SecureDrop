import hashlib
import json
import os
import sys
from password import get_pass_module, verify_password, getpass, hash_password
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID



DATA_FILE = "data.json"

class Session:
    def __init__(self, email, private_key, contacts_key):
        self.email = email
        self.private_key = private_key
        self.contacts_key = contacts_key

    def clear(self):
        self.email = None
        self.private_key = None
        self.contacts_key = None

def load_data():
    if not os.path.exists(DATA_FILE):
        return {"client": {}}
    with open(DATA_FILE, "r") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:  # empty or corrupt file
            print("Error: data.json is corrupted.")
            sys.exit(1)

def save_data(data):
    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=4)

def generate_certificate(name: str, email: str, password:str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, name),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        ]))
        .sign(key, hashes.SHA256())
    )

    with open(f'{email}-key.pem', "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
        ))

    with open(f'{email}-cert.pem', "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))

def trigger_registration(data):
    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip().lower()

    password = get_pass_module()
    if password is None:
        return False

    generate_certificate(name, email, password)
    password = hash_password(password)

    data["client"][email] = {"name": name, "password_hash": password}
    save_data(data)
    print("User Registered.")
    return True

def load_private_key(email: str, password: str):
    with open(f'{email}-key.pem', "rb") as f:
        return serialization.load_pem_private_key(f.read(), password.encode())

def load_contacts_key(data, email: str, password: str) -> bytes:
    # contacts key comes generated from password without save it to disk
    user = data["client"][email]
    if "contacts_salt" not in user:
        if "contacts" in user:
            raise ValueError("no contacts salt.")

        user["contacts_salt"] = os.urandom(16).hex()
        save_data(data)
    salt = bytes.fromhex(user["contacts_salt"])
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)



def login(data, max_attempts: int = 3):
    for _ in range(max_attempts):
        email = input("Enter Email Address: ").strip().lower()
        password = getpass("Enter Password: ")

        try:
            user = data["client"].get(email)
            if user is None:
                print("Email and Password Combination Invalid.\n")     #user not registered
                continue

            stored = user["password_hash"]
            ok = verify_password(password, stored)
            if not ok:
                print("Email and Password Combination Invalid.\n")
                continue

            key = load_private_key(email, password)
            contacts_key = load_contacts_key(data, email, password)
        except (OSError, ValueError, KeyError, TypeError):
            print("Could not load your private key. Login failed.\n")
            continue
        finally:
            del password

        print(f"Welcome back, {user['name']}.")
        return Session(email, key, contacts_key)

    print("Too many failed attempts.")
    return None