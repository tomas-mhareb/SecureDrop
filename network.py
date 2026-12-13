import json
import os
import socket
import threading
import time

from cryptography.exceptions import InvalidTag

from contacts import load_contacts
from crypto_utils import load_ca_cert
from secure_channel import (
    ProtocolError,
    accept_connection,
    connect_full,
    connect_resume,
    peers_lock,
    remember_peer,
)

DISCOVERY_PORT = 50505
# each running user takes the first free port from 50505 to 50514,
# so up to 10 users can run on one machine (works the same on macOS and Linux)
DISCOVERY_PORT_COUNT = 10
DISCOVER_MSG = b"SECUREDROP-DISCOVER-v1"
CONNECT_TIMEOUT = 5
NETWORK_ERRORS = (ProtocolError, OSError, ValueError, KeyError, TypeError)


def contacts_or_empty(data, session) -> dict:
    try:
        return load_contacts(data, session)
    except (InvalidTag, ValueError, TypeError, KeyError, AttributeError):
        return {}


class Listener:
    def __init__(self, data, session):
        self.data = data
        self.session = session
        self.ca_cert = load_ca_cert()
        self.instance_id = os.urandom(8).hex()
        self.running = True
        # a file offer waiting for the user to answer y/n (only one at a time)
        self.pending = None
        self.pending_lock = threading.Lock()

        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("", 0))
        self.tcp.listen()
        self.tcp.settimeout(0.5)
        self.port = self.tcp.getsockname()[1]

        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for port in range(DISCOVERY_PORT, DISCOVERY_PORT + DISCOVERY_PORT_COUNT):
            try:
                self.udp.bind(("", port))
                break
            except OSError:
                continue
        else:
            self.udp.close()
            self.tcp.close()
            raise OSError("all discovery ports are in use")
        self.udp.settimeout(0.5)

        threading.Thread(target=self._serve_udp, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()

    def stop(self):
        self.running = False
        self.tcp.close()
        self.udp.close()

    def _is_contact(self, email: str) -> bool:
        return email in contacts_or_empty(self.data, self.session)

    def _serve_udp(self):
        reply = json.dumps({"id": self.instance_id, "port": self.port}).encode()
        while self.running:
            try:
                message, addr = self.udp.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if message == DISCOVER_MSG:
                try:
                    self.udp.sendto(reply, addr)
                except OSError:
                    pass

    def _serve_tcp(self):
        while self.running:
            try:
                conn, addr = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        with conn:
            conn.settimeout(30)
            try:
                channel, info = accept_connection(
                    conn, addr, self.session, self.ca_cert, self.port, self._is_contact
                )
                request = channel.recv()
                if request.get("type") == "ping":
                    channel.send({"type": "pong"})
                elif request.get("type") == "file":
                    # imported here because transfer.py also imports network.py
                    from file_transfer import receive_file
                    receive_file(self, channel, info, request)
            except NETWORK_ERRORS:
                pass


def discover(listener, wait: float = 1.5) -> list:
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)
        # ask every discovery port on this machine and on the local network
        for port in range(DISCOVERY_PORT, DISCOVERY_PORT + DISCOVERY_PORT_COUNT):
            for target in ("127.0.0.1", "<broadcast>"):
                try:
                    sock.sendto(DISCOVER_MSG, (target, port))
                except OSError:
                    pass

        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            try:
                reply, addr = sock.recvfrom(1024)
                info = json.loads(reply)
                peer_id, port = str(info["id"]), int(info["port"])
            except socket.timeout:
                continue
            except (ValueError, KeyError, TypeError):
                continue
            except OSError:
                break
            if peer_id != listener.instance_id:
                found.setdefault(peer_id, (addr[0], port))
    return list(found.values())


def find_online(data, session, listener) -> dict:
    contacts = contacts_or_empty(data, session)
    online = {}

    for addr in discover(listener):
        try:
            with socket.create_connection(addr, timeout=CONNECT_TIMEOUT) as sock:
                channel, info = connect_full(sock, addr, session, listener.ca_cert, listener.port)
                if info["email"] not in contacts:
                    continue
                channel.send({"type": "ping"})
                if channel.recv().get("type") == "pong":
                    remember_peer(session, info)
                    online[info["email"]] = contacts[info["email"]]
        except NETWORK_ERRORS:
            continue

    return online


def list_contacts(data, session, listener):
    online = find_online(data, session, listener)
    if not online:
        print("  No contacts are online.")
        return
    print("  The following contacts are online:")
    for email, name in sorted(online.items()):
        print(f"  * {name} <{email}>")


def open_channel(session, email: str):
    with peers_lock:
        info = session.peers.get(email)
    if info is None:
        raise ProtocolError("contact is not online (run `list` first)")
    sock = socket.create_connection(info["addr"], timeout=CONNECT_TIMEOUT)
    try:
        return sock, connect_resume(sock, info)
    except NETWORK_ERRORS:
        sock.close()
        raise
