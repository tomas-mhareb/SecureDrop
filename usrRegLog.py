import datetime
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
CA_KEY_FILE = "ca-key.pem"
CA_CERT_FILE = "ca-cert.pem"


class Session:
    def __init__(self, email, private_key, contacts_key, cert_pem):
        self.email = email
        self.private_key = private_key
        self.contacts_key = contacts_key
        self.cert_pem = cert_pem
        self.peers = {}
        self.tickets = {}

    def clear(self):
        self.email = None
        self.private_key = None
        self.contacts_key = None
        self.cert_pem = None
        self.peers = {}
        self.tickets = {}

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

def generate_certificate(name: str, email: str, password: str) -> bool:
    try:
        with open(CA_KEY_FILE, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), None)
        with open(CA_CERT_FILE, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
    except FileNotFoundError:
        print("CA files not found. Run make_ca.py first.")
        return False

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, email)])
    now = datetime.datetime.now(datetime.timezone.utc)

    cert = (x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False)
        .sign(ca_key, hashes.SHA256()))

    with open(f"{email}-key.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode())))
    os.chmod(f"{email}-key.pem", 0o600)

    with open(f"{email}-cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return True

def trigger_registration(data):
    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip().lower()

    password = get_pass_module()
    if password is None:
        return False

    if not generate_certificate(name, email, password):
        return False
    password = hash_password(password)

    data["client"][email] = {"name": name, "password_hash": password}
    save_data(data)
    print("User Registered.")
    return True

def load_private_key(email: str, password: str):
    with open(f"{email}-key.pem", "rb") as f:
        return serialization.load_pem_private_key(f.read(), password.encode())

def load_certificate(email: str) -> bytes:
    with open(f"{email}-cert.pem", "rb") as f:
        return f.read()

def load_contacts_key(data, email: str, password: str) -> bytes:
    # The contacts key comes from the password without save it to disk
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

        user = data["client"].get(email)
        if user is None or not verify_password(password, user["password_hash"]):
            print("Email and Password Combination Invalid.\n")
            continue

        try:
            key = load_private_key(email, password)
            contacts_key = load_contacts_key(data, email, password)
            cert_pem = load_certificate(email)
        except (KeyError, OSError, TypeError, ValueError):
            print("Could not unlock your account files. Login failed.\n")
            continue
        finally:
            del password

        return Session(email, key, contacts_key, cert_pem)

    print("Too many failed attempts.")
    return None
