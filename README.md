# SecureDrop

SecureDrop is a Python command-line project for sharing files between computers on the same local network. Two people who have added each other as contacts can verify each other's identity and transfer an encrypted file after the recipient accepts it.

**Current version: Milestone 5 (all milestones complete).** You can register, log in, add contacts, list the contacts who are online and have added you back, and send them files.

## Project milestones

| Milestone | Feature | What it does | Status |
| --- | --- | --- | --- |
| 1 | User registration | Save a salted password hash, generate an RSA key pair and get a certificate signed by the CA. | Complete |
| 2 | User login | Verify credentials, unlock the private key and start the `secure_drop>` shell. | Complete |
| 3 | Adding contacts | `add` saves or updates a contact in an encrypted contact list. | Complete |
| 4 | Online contacts | `list` shows contacts who are online on the same network and have added you back, after both sides prove who they are. | Complete |
| 5 | Secure file transfer | `send` asks the contact to accept, then transfers the file encrypted and checks it arrived intact. | Complete |

## Setup

Use Python 3.10 or newer. Run these commands from the repository root.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
chmod +x secure_drop
```

## Create the CA (once)

The project assumes one trusted certificate authority (CA). Create it once:

```bash
python3 make_ca.py
```

This makes `ca-cert.pem` and `ca-key.pem`. Every client needs a copy of both files in the folder it runs from: `ca-key.pem` signs a user's certificate at registration, and `ca-cert.pem` checks other users' certificates. Anyone holding `ca-key.pem` can make a valid certificate, so in a real deployment only the CA would keep it. Never commit it.

## Register and log in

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
Exiting SecureDrop.

$ ./secure_drop
Enter Email Address: john@example.com
Enter Password:
Welcome to SecureDrop.
Type "help" for commands.
secure_drop> help
"add" -> Add a new contact
"list" -> List all online contacts
"send" -> Transfer file to contact
"exit" -> Exit SecureDrop
```

Passwords need at least 12 characters, with an uppercase letter, a lowercase letter, a digit and a special character.

## Add contacts and list who is online

```text
secure_drop> add
Enter Full Name: Jane Doe
Enter Email Address: jane@example.com
Contact Added.
secure_drop> list
  The following contacts are online:
  * Jane Doe <jane@example.com>
```

A contact appears only when both of you have added each other, both are logged in, and both certificates are signed by the same CA.

## Send a file

```text
secure_drop> send jane@example.com /Users/john/Documents/Report Final.pdf
  Waiting for contact to accept...
Contact has accepted the transfer request.
File has been successfully transferred.
```

On Jane's side:

```text
Contact 'John Doe <john@example.com>' is sending a file. Accept (y/n)? y
  Save in which folder? (press Enter for this folder):
  Receiving file...
  File saved to ./Report Final.pdf
```

You can drag a file into the terminal to type its path. Spaces, quotes and capital letters in the path are fine, because only the command word is lower-cased. The receiver must answer within 60 seconds. If a file with that name is already in the chosen folder, the transfer is declined, so nothing is overwritten.

## Try several users on one machine

Give each user their own folder with a copy of the code, `ca-cert.pem` and `ca-key.pem`, and run `./secure_drop` in a separate terminal for each. Up to 10 users can run on one machine.

## How `list` works

1. The client sends a UDP "discover" message to ports 50505 to 50514 on this machine and as a broadcast on the local network. Each running client listens on the first free port in that range and replies with only a random id and its TCP port. No names, emails or certificates are sent in the open.
2. For each reply, the client opens a TCP connection and does an X25519 key exchange. All later messages are encrypted with AES-GCM and carry sequence numbers, so they can't be changed or replayed.
3. Inside the encrypted channel, both sides send their certificate and an RSA-PSS signature over the key exchange. Each side checks that the CA signed the certificate and that the signature matches, which proves the other side holds the private key.
4. The answering side refuses anyone who isn't in its contact list. The asking side shows only people in its own list. So a contact is listed only if you have both added each other.

## How `send` works

1. The sender checks the email is in its contacts, finds the contact like `list` does, and reconnects using the keys saved from that `list` handshake.
2. It sends the file name and size. The receiver checks the sender is in its own contacts and asks its user y/n.
3. If accepted, the file goes in 64 KB pieces inside the encrypted channel. Each piece has a sequence number, so a replayed, missing or reordered piece stops the transfer.
4. The receiver writes to a `.part` file, then compares the SHA-256 of what it got with the sender's. Only if they match is the file renamed to its real name and the sender told "successfully transferred". Otherwise nothing is kept.

## Files created at run time

| File | Contents |
| --- | --- |
| `data.json` | Name, email, salted scrypt password hash, and the contact list encrypted with AES-GCM. |
| `<email>-key.pem` | The user's RSA private key, encrypted with their password (file mode 600). |
| `<email>-cert.pem` | The user's certificate, signed by the CA. |
| `ca-cert.pem`, `ca-key.pem` | The CA certificate and key. |

`.gitignore` excludes all of these. Keep them out of commits.

## Source files

| File | Purpose |
| --- | --- |
| `secure_drop` | Starts the program. |
| `main.py` | Registration prompt, login and the `secure_drop>` command loop. |
| `password.py` | Password policy, hashing and checking. |
| `usrRegLog.py` | Account data, key and certificate creation, login. |
| `contacts.py` | Encrypted contact list and the `add` command. |
| `make_ca.py` | Creates the CA once. |
| `crypto_utils.py` | Certificate checks, signatures, key exchange and key derivation. |
| `secure_channel.py` | The encrypted, authenticated connection between two clients. |
| `network.py` | Discovery, the background listener and the `list` command. |
| `file_transfer.py` | The `send` command and receiving files. |
