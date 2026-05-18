import socket
import threading
import hashlib
import re
import logging
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

PORT_TCP = 5000
SOCKET_TIMEOUT = 10
MAX_MSG_BYTES = 65_536

logging.basicConfig(
    filename="cliente.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    encoding="utf-8"
)

_RE_NOMBRE = re.compile(r"^[a-zA-Z0-9_\-]{1,20}$")


def validar_nombre(nombre: str) -> tuple[bool, str]:
    if not _RE_NOMBRE.match(nombre):
        return False, "Solo letras, números, _ o - (máx 20 chars)"
    return True, "OK"


def validar_password(pwd: str) -> tuple[bool, str]:
    if len(pwd) < 6:
        return False, "Mínimo 6 caracteres"
    if len(pwd) > 64:
        return False, "Máximo 64 caracteres"
    return True, "OK"


def sanitizar_mensaje(texto: str) -> str:
    texto = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x1b]", "", texto)
    return texto[:500]


def hash_password(pwd: str) -> str:
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()


def recv_exacto(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Conexión cerrada inesperadamente")
        buf += chunk
    return buf


def enviar_cifrado(conn: socket.socket, aes_key: bytes, texto: str) -> None:
    iv = get_random_bytes(16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    datos = cipher.encrypt(pad(texto.encode("utf-8"), AES.block_size))
    conn.sendall(iv + len(datos).to_bytes(4, "big") + datos)


def recibir_descifrado(conn: socket.socket, aes_key: bytes) -> str:
    iv = recv_exacto(conn, 16)
    raw_len = recv_exacto(conn, 4)
    n = int.from_bytes(raw_len, "big")

    if n == 0 or n > MAX_MSG_BYTES:
        raise ValueError(f"Longitud de mensaje inválida: {n} bytes")

    datos = recv_exacto(conn, n)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)

    return unpad(cipher.decrypt(datos), AES.block_size).decode("utf-8")


def escuchar(conn: socket.socket, aes_key: bytes, stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            msg = recibir_descifrado(conn, aes_key)
            logging.info(f"Mensaje recibido: {msg[:50]}")
            print(f"\r{msg}\n> ", end="", flush=True)
        except Exception as e:
            logging.error(f"Error al recibir mensaje: {e}")
            if not stop_event.is_set():
                print("\n[Conexión cerrada por el servidor]")
            break


def handshake(conn: socket.socket) -> bytes:
    raw_len = recv_exacto(conn, 4)
    n = int.from_bytes(raw_len, "big")

    pub_bytes = recv_exacto(conn, n)
    rsa_pub = RSA.import_key(pub_bytes)

    cifrador = PKCS1_OAEP.new(rsa_pub)

    aes_key = get_random_bytes(32)

    aes_cifrado = cifrador.encrypt(aes_key)

    conn.sendall(len(aes_cifrado).to_bytes(4, "big") + aes_cifrado)

    logging.info("Handshake RSA/AES realizado correctamente")

    return aes_key


def autenticar(conn: socket.socket, aes_key: bytes) -> bool:
    print("\n----------------------------------")
    print("    Bienvenido al chat")
    print("----------------------------------")
    print("  1) Iniciar sesión (LOGIN)")
    print("  2) Registrarse   (REGISTER)")

    while True:
        opcion = input("  Opción [1/2]: ").strip()

        if opcion == "1":
            accion = "LOGIN"
            break

        elif opcion == "2":
            accion = "REGISTER"
            break

        print("Opción inválida")

    while True:
        nombre = input("Usuario: ").strip()
        ok, msg = validar_nombre(nombre)

        if ok:
            break

        print(msg)

    while True:
        pwd = input("Contraseña: ").strip()
        ok, msg = validar_password(pwd)

        if ok:
            break

        print(msg)

    pwd_hash = hash_password(pwd)

    enviar_cifrado(conn, aes_key, accion)
    enviar_cifrado(conn, aes_key, nombre)
    enviar_cifrado(conn, aes_key, pwd_hash)

    respuesta = recibir_descifrado(conn, aes_key)

    if respuesta == "OK":
        logging.info(f"{accion} exitoso para usuario: {nombre}")
        print(f"\n   {accion} exitoso. Bienvenido, {nombre}!\n")
        return True

    else:
        logging.warning(f"Intento fallido de {accion} para usuario: {nombre}")
        print(f"\n   {respuesta}\n")
        return False


def main():
    server_ip = input("IP del servidor: ").strip()

    if not server_ip:
        server_ip = "127.0.0.1"

    try:
        conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        conn.settimeout(SOCKET_TIMEOUT)

        conn.connect((server_ip, PORT_TCP))

        conn.settimeout(None)

        logging.info(f"Conectado al servidor {server_ip}:{PORT_TCP}")

    except Exception as e:
        logging.error(f"Error de conexión: {e}")
        print(f"No se pudo conectar a {server_ip}:{PORT_TCP} → {e}")
        return

    try:
        aes_key = handshake(conn)

        print("Canal cifrado AES-256-CBC establecido")

        logging.info("Canal cifrado AES-256-CBC establecido")

    except Exception as e:
        logging.error(f"Error en handshake: {e}")
        print(f"Error en handshake: {e}")
        conn.close()
        return

    if not autenticar(conn, aes_key):
        conn.close()
        return

    print("  Comandos disponibles:")
    print("    ALL:mensaje          → mensaje a todos")
    print("    TO:usuario:mensaje   → mensaje privado")
    print("    LIST                 → ver usuarios conectados")
    print("    EXIT                 → salir del programa\n")

    stop_event = threading.Event()

    hilo = threading.Thread(
        target=escuchar,
        args=(conn, aes_key, stop_event),
        daemon=True
    )

    hilo.start()

    while True:
        try:
            texto = input("> ").strip()

            if not texto:
                continue

            texto = sanitizar_mensaje(texto)

            enviar_cifrado(conn, aes_key, texto)

            logging.info(f"Mensaje enviado: {texto[:50]}")

            if texto.upper() == "EXIT":
                print("Saliendo...")
                logging.info("Cliente salió del chat")
                stop_event.set()
                break

        except KeyboardInterrupt:
            stop_event.set()

            try:
                enviar_cifrado(conn, aes_key, "EXIT")
            except Exception:
                pass

            logging.info("Cliente cerró el programa con Ctrl+C")

            print("\nSaliendo...")
            break

        except Exception as e:
            logging.error(f"Error general: {e}")
            print(f"Error: {e}")
            stop_event.set()
            break

    conn.close()

    logging.info("Conexión cerrada")


if __name__ == "__main__":
    main()