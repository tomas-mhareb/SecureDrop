import json
import re
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from password import get_pass_module, hash_password

DATA_FILE = Path(__file__).resolve().parent / "data.json"

def load_data():
    if not DATA_FILE.exists():
        return {"client": {}}

    # stop if the existing data is damaged
    with DATA_FILE.open("r") as f:
        data = json.load(f)
    if not isinstance(data, dict) or not isinstance(data.get("client"), dict):
        raise ValueError("Invalid data.json format.")
    return data

def save_data(data):
    f = DATA_FILE.open("x")
    try:
        with f:
            json.dump(data, f, indent=4)
    except (OSError, KeyboardInterrupt):
        DATA_FILE.unlink(missing_ok=True)
        raise
def generate_csr(name: str, email: str, password: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, name),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        ]))
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]),
                       critical=False)
        .sign(key, hashes.SHA256())
    )

    # keep encrypted private key on this client
    private_key = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
    )
    return private_key, csr.public_bytes(serialization.Encoding.PEM)


def trigger_registration(data):
    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip().lower()

    if not name:
        print("Full name is required.")
        return False

    if not re.fullmatch(r"[a-z0-9._%+-]+@[a-z0-9.-]+", email):
        print("Invalid email address.")
        return False

    password = get_pass_module()
    if password is None:
        return False

    private_key, csr = generate_csr(name, email, password)
    data["client"][email] = {"name": name, "password_hash": hash_password(password)}

    # only CSR goes to the existing CA for signing
    key_file = DATA_FILE.parent / f"{email}-key.pem"
    csr_file = DATA_FILE.parent / f"{email}-csr.pem"
    created = []
    try:
        for path, contents in [(key_file, private_key), (csr_file, csr)]:
            with path.open("xb") as f:
                created.append(path)
                f.write(contents)
        save_data(data)
    except (OSError, KeyboardInterrupt):
        for path in created:
            path.unlink(missing_ok=True)
        del data["client"][email]
        raise

    print("User Registered.")
    print("Certificate request ready for the CA:", csr_file.name)
    return True