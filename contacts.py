import json
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from usrRegLog import save_data

def load_contacts(data, session) -> dict:
    user = data["client"][session.email]
    saved_contacts = user.get("contacts")
    if saved_contacts is None:
        return {}

    saved_bytes = bytes.fromhex(saved_contacts)
    nonce = saved_bytes[:12]
    ciphertext = saved_bytes[12:]

    cipher = AESGCM(session.contacts_key)
    account_email = session.email.encode()
    contact_bytes = cipher.decrypt(nonce, ciphertext, account_email)
    contacts = json.loads(contact_bytes)
    return contacts


def save_contacts(data, session, contacts: dict):

    # generate fresh one each encryption
    nonce = os.urandom(12)
    contact_text = json.dumps(contacts)
    contact_bytes = contact_text.encode()

    cipher = AESGCM(session.contacts_key)
    account_email = session.email.encode()
    ciphertext = cipher.encrypt(nonce, contact_bytes, account_email)

    saved_bytes = nonce + ciphertext
    user = data["client"][session.email]
    user["contacts"] = saved_bytes.hex()
    save_data(data)


def add_contact(data, session):
    name = input("Enter Full Name: ").strip()
    email = input("Enter Email Address: ").strip().lower()

    if name == "":
        print("Name cannot be empty.")
        return False
    if email == "":
        print("Email cannot be empty.")
        return False
    try:
        contacts = load_contacts(data, session)
    except (InvalidTag, ValueError, TypeError):
        print("Could not verify or read the saved contacts.")
        return False

    contacts[email] = name
    save_contacts(data, session, contacts)
    print("Contact Added.")
    return True