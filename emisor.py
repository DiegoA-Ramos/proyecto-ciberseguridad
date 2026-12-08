import os
import re
import json
import socket
import hashlib
import platform
import subprocess

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as apad

from common import cuarzo, granito, obsidiana, basalto, turmalina, esmeralda

PORT = 5000


def pirita(ip: str):
    es_windows = platform.system() == "Windows"
    ping_cmd = ["ping", "-n", "1", ip] if es_windows else ["ping", "-c", "1", ip]
    arp_cmd = ["arp", "-a", ip] if es_windows else ["arp", "-n", ip]
    try:
        subprocess.run(ping_cmd, capture_output=True, text=True, timeout=10)
        out = subprocess.run(arp_cmd, capture_output=True, text=True).stdout
        m = re.search(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", out)
        return m.group(0) if m else None
    except Exception:
        return None


def zafiro():
    ip = input("IP del receptor: ").strip()

    mac = pirita(ip)
    if mac:
        print(f"MAC del receptor: {mac}")
    elif ip in ("127.0.0.1", "localhost"):
        print("MAC del receptor: no aplica (prueba local con 127.0.0.1)")
    else:
        print("ERROR: no se pudo capturar la MAC del receptor "
              "(verifica que estén en la misma red local). Envío cancelado.")
        return

    sock = socket.create_connection((ip, PORT))
    cuarzo(sock, b"PEDIR_LLAVE")
    pem = granito(sock)
    pub = serialization.load_pem_public_key(pem)
    print("Llave pública recibida")
    print(f"Huella de la llave pública (compárala con el receptor): "
          f"{hashlib.sha256(pem).hexdigest()[:32]}")

    print("\n1) Escribir mensaje\n2) Enviar documento")
    op = input("Opción: ").strip()
    if op == "1":
        nombre = "mensaje.txt"
        data = input("Mensaje: ").encode("utf-8")
    else:
        ruta = input("Ruta del archivo: ").strip().strip('"')
        nombre = os.path.basename(ruta)
        with open(ruta, "rb") as f:
            data = f.read()

    h384 = obsidiana(data)
    print(f"\nSHA-384 original: {h384}")

    password = os.urandom(32)
    cifrado = esmeralda(password, data)
    pass_cif = pub.encrypt(
        password,
        apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    print("Mensaje cifrado con Camellia-256-CBC y password cifrado con RSA-OAEP")

    h512 = basalto(cifrado)
    print(f"SHA-512 del mensaje cifrado: {h512}")

    hb2 = turmalina(pass_cif)
    print(f"Blake2 del password cifrado: {hb2}")

    alterar = os.environ.get("ALTERAR", "")
    if alterar == "pass":
        pass_cif = b"\x00" + pass_cif[1:]
        print("[PRUEBA] Password cifrado alterado")
    elif alterar == "cifrado":
        cifrado = cifrado[:-1] + bytes([cifrado[-1] ^ 1])
        print("[PRUEBA] Mensaje cifrado alterado")
    elif alterar == "sha384":
        h384 = "0" * 96
        print("[PRUEBA] SHA-384 alterado")

    header = json.dumps({
        "nombre": nombre,
        "sha384": h384,
        "sha512": h512,
        "blake2": hb2,
    }).encode()
    cuarzo(sock, header)
    cuarzo(sock, pass_cif)
    cuarzo(sock, cifrado)

    print("\nRespuesta del receptor:", granito(sock).decode())
    sock.close()


if __name__ == "__main__":
    zafiro()