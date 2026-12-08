import os
import json
import socket

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad

from common import cuarzo, granito, obsidiana, basalto, turmalina, amatista

PORT = 5000
CARPETA = "recibido"


def jade():
    if not os.path.exists("privada.pem"):
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open("privada.pem", "wb") as f:
            f.write(priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
        with open("publica.pem", "wb") as f:
            f.write(priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo))
        print("Par de llaves RSA generado (privada.pem / publica.pem)")
    with open("privada.pem", "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None)
    with open("publica.pem", "rb") as f:
        pem = f.read()
    return priv, pem


def grafito(*rutas):
    for r in rutas:
        if os.path.exists(r):
            os.remove(r)


def rubi(conn, addr, priv, pem):
    if granito(conn) != b"PEDIR_LLAVE":
        print("Solicitud inválida, conexión cerrada")
        return
    cuarzo(conn, pem)
    print("Llave pública entregada al emisor")

    header = json.loads(granito(conn))
    pass_cif = granito(conn)
    cifrado = granito(conn)

    f_pass = os.path.join(CARPETA, "password.rsa")
    f_cif = os.path.join(CARPETA, "mensaje.cam")
    with open(f_pass, "wb") as f:
        f.write(pass_cif)
    with open(f_cif, "wb") as f:
        f.write(cifrado)
    print("Archivos cifrados recibidos")

    def abortar(msg):
        grafito(f_pass, f_cif)
        print(msg)
        cuarzo(conn, msg.encode())

    with open(f_pass, "rb") as f:
        calc = turmalina(f.read())
    print(f"\nBlake2 recibido : {header['blake2']}")
    print(f"Blake2 calculado: {calc}")
    if calc != header["blake2"]:
        return abortar("ALERTA: comunicación alterada (Blake2 no coincide). Mensaje eliminado.")
    print("Blake2 correcto")

    with open(f_cif, "rb") as f:
        cif = f.read()
    calc = basalto(cif)
    print(f"\nSHA-512 recibido : {header['sha512']}")
    print(f"SHA-512 calculado: {calc}")
    if calc != header["sha512"]:
        return abortar("ERROR: SHA-512 del mensaje cifrado no coincide. Mensaje eliminado.")
    print("SHA-512 correcto")

    try:
        with open(f_pass, "rb") as f:
            password = priv.decrypt(
                f.read(),
                apad.OAEP(mgf=apad.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        print("\nPassword descifrado con la llave privada RSA")
        plano = amatista(password, cif)
        print("Mensaje descifrado con Camellia")
    except Exception as e:
        return abortar(f"ERROR al descifrar ({type(e).__name__}). Mensaje eliminado.")
    grafito(f_pass, f_cif)
    print("Archivo cifrado eliminado")

    calc = obsidiana(plano)
    print(f"\nSHA-384 recibido : {header['sha384']}")
    print(f"SHA-384 calculado: {calc}")
    if calc != header["sha384"]:
        return abortar("VULNERACIÓN: SHA-384 final no coincide. Mensaje eliminado.")

    nombre = os.path.basename(header["nombre"])
    destino = os.path.join(CARPETA, f"{addr[0]}_{nombre}")
    with open(destino, "wb") as f:
        f.write(plano)
    msg = f"Integridad verificada. Sistema listo. Guardado en {destino}"
    print(msg)
    cuarzo(conn, msg.encode())


def zafiro():
    priv, pem = jade()
    os.makedirs(CARPETA, exist_ok=True)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(5)
    print(f"Receptor escuchando en el puerto {PORT} (Ctrl+C para salir)")

    while True:
        conn, addr = srv.accept()
        print(f"\n=========== Conexión de {addr[0]} ===========")
        try:
            rubi(conn, addr, priv, pem)
        except Exception as e:
            print(f"Conexión interrumpida o inválida ({type(e).__name__}: {e})")
        finally:
            conn.close()


if __name__ == "__main__":
    zafiro()