# What changed from the Milestone 5 files you sent

- network.py: the Milestone 4 version (the discovery that works on a Mac), plus the Milestone 5 hooks from yours (pending offer, file request goes to file_transfer.receive_file, find_online). I removed the duplicate CHUNK_SIZE/ANSWER_TIMEOUT and the "Listener error"/"Discovery error" prints, which popped up in the middle of the prompt every time someone who isn't a mutual contact was found.
- usrRegLog.py: your new certificate (email in CN plus SAN) is kept. I put back the Milestone 4 fixes: a corrupted data.json stops with an error, the salt check, "Email and Password Combination Invalid.", no unused registration(). The error message now says make_ca.py instead of create_ca.py.
- main.py: your send command, with Ctrl+C at the login prompt handled again (as in Milestone 4). Only the command word is lower-cased, so file paths keep their capital letters.
- README.md: updated for Milestone 5.
- Not changed: file_transfer.py, crypto_utils.py, secure_channel.py, contacts.py, password.py, make_ca.py.
