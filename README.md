# SecureDrop

SecureDrop is a Python command-line project for sharing files between Linux computers on the same local network. The goal is to let two people who have added each other as contacts verify each other’s identity and transfer an encrypted file after the recipient accepts it.

**Current version — Milestone 1.** You can register one user per client and generate a certificate signing request. The program runs locally and exits after registration.

## Project milestones

| Milestone | Feature | What it does | Status |
| --- | --- | --- | --- |
| 1 | User registration | Save a salted password hash, generate an RSA key pair and prepare a certificate request. | Complete |
| 2 | User login | Verify credentials, unlock the private key and start the interactive shell. | Planned |
| 3 | Adding contacts | Use `add` to save or update a contact in an encrypted contact list. | Planned |
| 4 | Online contacts | Use `list` to show mutually authenticated contacts who are online on the same network and have added you back. | Planned |
| 5 | Secure file transfer | Use `send` to request approval, transfer encrypted files in chunks, reject replays and verify file integrity. | Planned |

## Run on Linux

Use Python 3.10 or newer with `pip` and `venv`. Run these commands from the repository root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
chmod +x secure_drop
./secure_drop
```

## Register a user

Choose `y` and enter your full name and email address. The email address identifies your account. Use at least 12 characters, including an uppercase letter, a lowercase letter, a digit and a special character. Password input stays hidden.

```text
$ ./secure_drop
No users are registered with this client.
Do you want to register a new user (y/n)? y
Enter Full Name: John Doe
Enter Email Address: john@example.com
Enter Password:
Re-enter Password:
Passwords Match.
User Registered.
Certificate request ready for the CA: john@example.com-csr.pem
Exiting SecureDrop.
```

Run `./secure_drop` again to verify registration. You should see `A user is already registered with this client.` The program then exits. Login will be available in Milestone 2.

## Files created during registration

| File | Contents |
| --- | --- |
| `data.json` | Full name and email in plain text, plus a random 16-byte salt and a scrypt password hash. |
| `<email>-key.pem` | A 2048-bit RSA private key encrypted with the registration password. |
| `<email>-csr.pem` | A certificate signing request (CSR) containing the public key, name and email address. |

The project assumes an existing trusted certificate authority (CA). To obtain a signed certificate, submit only the CSR to the CA. **Keep the private key on the client.** The program does not contact the CA automatically.

The repository’s `.gitignore` excludes all three generated files. Keep them out of commits.

## Source files

| File | Purpose |
| --- | --- |
| `secure_drop` | Launches the application. |
| `main.py` | Checks for an existing account and prompts for registration. |
| `usrRegLog.py` | Reads and saves account data, generates the key pair and creates the CSR. |
| `password.py` | Checks password requirements, confirms input, hashes passwords and provides a verification function for login. |
| `requirements.txt` | Lists the Python dependency, `cryptography`. |
