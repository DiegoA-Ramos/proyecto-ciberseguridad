import os
import struct
import hashlib
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def cuarzo(sock, data: bytes):
    sock.sendall(struct.pack(">Q", len(data)) + data)


def topacio(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(min(65536, n - len(buf)))
        if not chunk:
            raise ConnectionError("Conexión cerrada antes de tiempo")
        buf += chunk
    return buf


def granito(sock) -> bytes:
    (n,) = struct.unpack(">Q", topacio(sock, 8))
    return topacio(sock, n)


def obsidiana(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def basalto(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def turmalina(data: bytes) -> str:
    return hashlib.blake2b(data).hexdigest()


def esmeralda(password: bytes, data: bytes) -> bytes:
    salt = os.urandom(16)
    iv = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password, salt, 200_000, dklen=32)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.Camellia(key), modes.CBC(iv)).encryptor()
    return salt + iv + enc.update(padded) + enc.finalize()


def amatista(password: bytes, blob: bytes) -> bytes:
    salt, iv, ct = blob[:16], blob[16:32], blob[32:]
    key = hashlib.pbkdf2_hmac("sha256", password, salt, 200_000, dklen=32)
    dec = Cipher(algorithms.Camellia(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ct) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()