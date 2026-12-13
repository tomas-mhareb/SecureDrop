import hashlib
import json
import os
import struct
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_utils import (
    cert_email,
    derive_keys,
    new_ephemeral_key,
    shared_secret,
    sign,
    verify_cert,
    verify_signature,
)

PROTOCOL = b"SecureDrop-v1"
MAX_FRAME = 16 * 1024 * 1024
FULL = b"H"
RESUME = b"R"

peers_lock = threading.Lock()


class ProtocolError(Exception):
    pass


def send_frame(sock, data: bytes):
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProtocolError("connection closed")
        buf += chunk
    return buf


def recv_frame(sock) -> bytes:
    (length,) = struct.unpack("!I", recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ProtocolError("message too large")
    return recv_exact(sock, length)


class SecureChannel:
    def __init__(self, sock, send_key: bytes, recv_key: bytes):
        self.sock = sock
        self._send_aes = AESGCM(send_key)
        self._recv_aes = AESGCM(recv_key)
        self.send_seq = int.from_bytes(os.urandom(8), "big") >> 1
        self.recv_seq = None

    def send_bytes(self, data: bytes):
        header = self.send_seq.to_bytes(8, "big")
        nonce = bytes(4) + header
        send_frame(self.sock, header + self._send_aes.encrypt(nonce, data, header))
        self.send_seq += 1

    def recv_bytes(self) -> bytes:
        frame = recv_frame(self.sock)
        if len(frame) < 8 + 16:
            raise ProtocolError("message too short")
        header, ciphertext = frame[:8], frame[8:]
        seq = int.from_bytes(header, "big")
        if self.recv_seq is not None and seq != self.recv_seq:
            raise ProtocolError("replayed or out-of-order message")
        try:
            data = self._recv_aes.decrypt(bytes(4) + header, ciphertext, header)
        except InvalidTag:
            raise ProtocolError("message was tampered with or used the wrong key")
        self.recv_seq = seq + 1
        return data

    def send(self, message: dict):
        self.send_bytes(json.dumps(message).encode())

    def recv(self) -> dict:
        try:
            message = json.loads(self.recv_bytes())
        except ValueError:
            raise ProtocolError("message is not valid JSON")
        if not isinstance(message, dict):
            raise ProtocolError("unexpected message")
        return message


def _keys_for(secret: bytes, initiator_pub: bytes, responder_pub: bytes) -> dict:
    transcript = hashlib.sha256(PROTOCOL + initiator_pub + responder_pub).digest()
    hs_i2r, hs_r2i, i2r, r2i, resume_secret, ticket = derive_keys(secret, transcript, 6)
    return {
        "transcript": transcript,
        "hs_i2r": hs_i2r, "hs_r2i": hs_r2i,
        "i2r": i2r, "r2i": r2i,
        "resume_secret": resume_secret,
        "ticket": ticket[:16],
    }


def _identity_message(session, transcript: bytes, role: bytes, my_port: int) -> dict:
    return {
        "cert": session.cert_pem.decode(),
        "sig": sign(session.private_key, transcript + role).hex(),
        "port": my_port,
    }


def _check_identity(message: dict, ca_cert, transcript: bytes, role: bytes):
    try:
        cert_pem = message["cert"].encode()
        signature = bytes.fromhex(message["sig"])
        port = int(message["port"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ProtocolError("malformed identity message")

    try:
        cert = verify_cert(cert_pem, ca_cert)
        email = cert_email(cert)
    except (ValueError, IndexError) as err:
        raise ProtocolError(f"certificate rejected: {err}")

    if not verify_signature(cert.public_key(), signature, transcript + role):
        raise ProtocolError("identity proof failed (possible impersonation)")
    return email, port


def remember_peer(session, info: dict):
    with peers_lock:
        old = session.peers.get(info["email"])
        if old:
            session.tickets.pop(old["ticket"], None)
        session.peers[info["email"]] = info
        session.tickets[info["ticket"]] = info["email"]


def connect_full(sock, peer_addr, session, ca_cert, my_port: int):
    eph_private, eph_public = new_ephemeral_key()
    send_frame(sock, FULL + eph_public)
    peer_public = recv_frame(sock)
    try:
        secret = shared_secret(eph_private, peer_public)
    except ValueError:
        raise ProtocolError("bad key exchange")
    keys = _keys_for(secret, eph_public, peer_public)

    handshake = SecureChannel(sock, keys["hs_i2r"], keys["hs_r2i"])
    handshake.send(_identity_message(session, keys["transcript"], b"initiator", my_port))
    peer_email, peer_port = _check_identity(
        handshake.recv(), ca_cert, keys["transcript"], b"responder"
    )
    if peer_email == session.email:
        raise ProtocolError("connected to ourselves")

    channel = SecureChannel(sock, keys["i2r"], keys["r2i"])
    info = {
        "email": peer_email,
        "addr": (peer_addr[0], peer_port),
        "ticket": keys["ticket"],
        "secret": keys["resume_secret"],
    }
    return channel, info


def connect_resume(sock, info: dict):
    nonce_i = os.urandom(16)
    send_frame(sock, RESUME + info["ticket"] + nonce_i)
    nonce_r = recv_frame(sock)
    if len(nonce_r) != 16:
        raise ProtocolError("bad resume reply")
    i2r, r2i = derive_keys(
        info["secret"], PROTOCOL + b"resume" + info["ticket"] + nonce_i + nonce_r, 2
    )
    return SecureChannel(sock, i2r, r2i)


def accept_connection(sock, peer_addr, session, ca_cert, my_port: int, is_contact):
    first = recv_frame(sock)
    if len(first) == 33 and first[:1] == FULL:
        return _accept_full(sock, first[1:], peer_addr, session, ca_cert, my_port, is_contact)
    if len(first) == 33 and first[:1] == RESUME:
        return _accept_resume(sock, first[1:17], first[17:], session)
    raise ProtocolError("unknown hello")


def _accept_full(sock, peer_public, peer_addr, session, ca_cert, my_port, is_contact):
    eph_private, eph_public = new_ephemeral_key()
    send_frame(sock, eph_public)
    try:
        secret = shared_secret(eph_private, peer_public)
    except ValueError:
        raise ProtocolError("bad key exchange")
    keys = _keys_for(secret, peer_public, eph_public)

    handshake = SecureChannel(sock, keys["hs_r2i"], keys["hs_i2r"])
    peer_email, peer_port = _check_identity(
        handshake.recv(), ca_cert, keys["transcript"], b"initiator"
    )
    if peer_email == session.email or not is_contact(peer_email):
        raise ProtocolError("not one of our contacts")
    handshake.send(_identity_message(session, keys["transcript"], b"responder", my_port))

    channel = SecureChannel(sock, keys["r2i"], keys["i2r"])
    info = {
        "email": peer_email,
        "addr": (peer_addr[0], peer_port),
        "ticket": keys["ticket"],
        "secret": keys["resume_secret"],
    }
    remember_peer(session, info)
    return channel, info


def _accept_resume(sock, ticket, nonce_i, session):
    with peers_lock:
        email = session.tickets.get(ticket)
        info = session.peers.get(email) if email else None
    if info is None:
        raise ProtocolError("unknown resume ticket")
    nonce_r = os.urandom(16)
    send_frame(sock, nonce_r)
    i2r, r2i = derive_keys(
        info["secret"], PROTOCOL + b"resume" + ticket + nonce_i + nonce_r, 2
    )
    return SecureChannel(sock, r2i, i2r), info
