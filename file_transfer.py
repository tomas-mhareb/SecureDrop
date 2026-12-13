import hashlib
import hmac
import os
import threading

from network import (
    NETWORK_ERRORS,
    contacts_or_empty,
    find_online,
    open_channel,
)
from secure_channel import ProtocolError, peers_lock

CHUNK_SIZE = 64 * 1024
ANSWER_TIMEOUT = 60

def send_file(data, session, listener, email: str, path: str):
    contacts = contacts_or_empty(data, session)
    if email not in contacts:
        print("  That email is not in your contacts.")
        return False

    path = os.path.expanduser(path.strip("'\"").replace("\\ ", " "))
    if not os.path.isfile(path):
        print("  File not found.")
        return False
    size = os.path.getsize(path)
    filename = os.path.basename(path)

    with peers_lock:
        known = email in session.peers
    if not known:
        find_online(data, session, listener)

    try:
        sock, channel = open_channel(session, email)
    except NETWORK_ERRORS:
        find_online(data, session, listener)
        try:
            sock, channel = open_channel(session, email)
        except NETWORK_ERRORS:
            print("  Contact is not online.")
            return False

    with sock:
        try:
            sock.settimeout(ANSWER_TIMEOUT + 30)
            channel.send({"type": "file", "filename": filename, "size": size})
            print("  Waiting for contact to accept...")
            answer = channel.recv()
            if answer.get("type") != "accept":
                print("  Contact declined the transfer request.")
                return False
            print("Contact has accepted the transfer request.")

            file_hash = hashlib.sha256()
            sent = 0
            with open(path, "rb") as f:
                while sent < size:
                    chunk = f.read(min(CHUNK_SIZE, size - sent))
                    if not chunk:
                        raise ValueError("file got shorter while sending")
                    channel.send_bytes(chunk)
                    file_hash.update(chunk)
                    sent += len(chunk)
            channel.send({"type": "done", "sha256": file_hash.hexdigest()})

            result = channel.recv()
        except NETWORK_ERRORS as err:
            print(f"  File transfer failed: {err}")
            return False

    if result.get("type") == "result" and result.get("ok") is True:
        print("File has been successfully transferred.")
        return True
    print("  File transfer failed: the received file did not match.")
    return False


def receive_file(listener, channel, info, request):
    contacts = contacts_or_empty(listener.data, listener.session)
    email = info["email"]
    if email not in contacts:
        return
    name = contacts[email]

    filename = os.path.basename(str(request.get("filename", "")))
    size = request.get("size")
    if filename in ("", ".", "..") or not isinstance(size, int) or size < 0:
        channel.send({"type": "decline"})
        return

    offer = {
        "name": name,
        "email": email,
        "filename": filename,
        "size": size,
        "save_path": None,                 # set by answer_transfer() if accepted
        "answered": threading.Event(),
        "finished": threading.Event(),
    }
    with listener.pending_lock:
        if listener.pending is not None:   # already asking about another file
            channel.send({"type": "decline"})
            return
        listener.pending = offer

    print(f"\nContact '{name} <{email}>' is sending a file. Accept (y/n)? ", end="", flush=True)

    try:
        offer["answered"].wait(ANSWER_TIMEOUT)
        with listener.pending_lock:
            timed_out = listener.pending is offer
            if timed_out:
                listener.pending = None
        if timed_out:
            channel.send({"type": "decline"})
            print("\n  Transfer request timed out.\nsecure_drop> ", end="", flush=True)
            return
        offer["answered"].wait()

        if offer["save_path"] is None:
            channel.send({"type": "decline"})
            return
        channel.send({"type": "accept"})

        temp_path = offer["save_path"] + ".part"
        try:
            file_hash = receive_chunks(channel, temp_path, size)
            ok = verify_file(channel, file_hash)
            if ok:
                os.replace(temp_path, offer["save_path"])
            channel.send({"type": "result", "ok": ok})
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)
        if ok:
            print(f"  File saved to {offer['save_path']}")
        else:
            print("  File transfer failed: the file did not match. Nothing was saved.")
    except NETWORK_ERRORS as err:
        print(f"  File transfer failed: {err}")
    finally:
        offer["finished"].set()


def receive_chunks(channel, temp_path: str, size: int) -> str:
    file_hash = hashlib.sha256()
    received = 0
    with open(temp_path, "wb") as f:
        while received < size:
            chunk = channel.recv_bytes()
            if received + len(chunk) > size:
                raise ProtocolError("sender sent more data than announced")
            f.write(chunk)
            file_hash.update(chunk)
            received += len(chunk)
    return file_hash.hexdigest()


def verify_file(channel, file_hash: str) -> bool:
    done = channel.recv()
    if done.get("type") != "done":
        return False
    expected = str(done.get("sha256", ""))
    return hmac.compare_digest(expected, file_hash)

def answer_transfer(listener, answer: str):
    with listener.pending_lock:
        offer = listener.pending
        listener.pending = None
    if offer is None:
        return

    try:
        answer = answer.strip().lower()
        while answer not in ("y", "n"):
            answer = input("  Please answer y or n. Accept (y/n)? ").strip().lower()

        if answer == "y":
            folder = input("  Save in which folder? (press Enter for this folder): ").strip()
            folder = os.path.expanduser(folder.strip("'\"").replace("\\ ", " ")) or "."
            save_path = os.path.join(folder, offer["filename"])
            if not os.path.isdir(folder):
                print("  That folder does not exist. Transfer declined.")
            elif os.path.exists(save_path):
                print("  A file with that name is already there. Transfer declined.")
            else:
                offer["save_path"] = save_path
                print("  Receiving file...")
        else:
            print("  Transfer declined.")
    finally:
        offer["answered"].set()
    if offer["save_path"] is not None:
        offer["finished"].wait()
