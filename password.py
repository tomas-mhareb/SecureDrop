import hashlib, hmac, os
from getpass import getpass
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt.hex() + h.hex()

def verify_password(password: str, stored: str) -> bool:
    salt = bytes.fromhex(stored[:32])
    expected = bytes.fromhex(stored[32:])
    h = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(h, expected)


def check_policy(password: str) -> list[str]:
    """Return a list of unmet requirements (empty list = password is OK)."""
    problems = []
    if len(password) < 12:
        problems.append("at least 12 characters")
    if not any(c.islower() for c in password):
        problems.append("a lowercase letter")
    if not any(c.isupper() for c in password):
        problems.append("an uppercase letter")
    if not any(c.isdigit() for c in password):
        problems.append("a digit")
    if not any(not c.isalnum() for c in password):
        problems.append("a special character")
    return problems

def get_pass_module(max_attempts: int = 3):
    for _ in range(max_attempts):
        password = getpass("Enter Password: ")

        problems = check_policy(password)
        if problems:
            print("Password does not meet the policy. It needs:")
            for p in problems:
                print(f"  - {p}")
            print()
            continue

        re_password = getpass("Re-enter Password: ")
        if password != re_password:
            print("Passwords do not match. Try again.\n")
            continue

        print("\nPasswords Match.")
        return password

    print("Too many failed attempts.")
    return None