import datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

CA_CERT_FILE = "ca-cert.pem"


def load_ca_cert(path: str = CA_CERT_FILE) -> x509.Certificate:
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())


def verify_cert(cert_pem: bytes, ca_cert: x509.Certificate) -> x509.Certificate:
    cert = x509.load_pem_x509_certificate(cert_pem)

    if cert.issuer != ca_cert.subject:
        raise ValueError("certificate was not issued by our CA")
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise ValueError("certificate has a bad CA signature")

    now = datetime.datetime.now(datetime.timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError("certificate is expired or not valid yet")
    return cert


def cert_email(cert: x509.Certificate) -> str:
    return cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)[0].value.lower()


_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign(private_key, data: bytes) -> bytes:
    return private_key.sign(data, _PSS, hashes.SHA256())


def verify_signature(public_key, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def new_ephemeral_key():
    private_key = x25519.X25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private_key, public_bytes


def shared_secret(private_key, peer_public_bytes: bytes) -> bytes:
    if len(peer_public_bytes) != 32:
        raise ValueError("bad public key")
    peer_public = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
    return private_key.exchange(peer_public)


def derive_keys(secret: bytes, context: bytes, count: int) -> list:
    material = HKDF(
        algorithm=hashes.SHA256(), length=32 * count, salt=None, info=context
    ).derive(secret)
    return [material[i * 32:(i + 1) * 32] for i in range(count)]
