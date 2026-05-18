import socket
import threading
import re
import logging
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

PORT_TCP = 5000

logging.basicConfig(
    filename="cliente.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    encoding="utf-8"
)

RE_NOMBRE = re.compile(r"^[a-zA-Z0-9_\-]{1,20}$")


def validar_nombre(nombre):
    if not RE_NOMBRE.match(nombre):
        return False, "Solo letras, números, _ o - (máx 20 chars)"
    return True, "OK"


def validar_password(pwd):
    if len(pwd) < 6:
        return False, "Mínimo 6 caracteres"
    if len(pwd) > 64:
        return False, "Máximo 64 caracteres"
    return True, "OK"


def sanitizar_mensaje(texto):
    texto = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x1b]", "", texto)
    return texto[:500]


def enviar_msg(conn, clave_aes, texto):
    iv = get_random_bytes(16)
    cipher = AES.new(clave_aes, AES.MODE_CBC, iv)
    datos = cipher.encrypt(pad(texto.encode("utf-8"), AES.block_size))
    conn.sendall(iv + len(datos).to_bytes(4, "big") + datos)


def recibir_msg(conn, clave_aes):
    iv = conn.recv(16)
    raw_len = conn.recv(4)
    n = int.from_bytes(raw_len, "big")
    datos = conn.recv(n)
    cipher = AES.new(clave_aes, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(datos), AES.block_size).decode("utf-8")


def escuchar(conn, clave_aes):
    while True:
        try:
            msg = recibir_msg(conn, clave_aes)
            logging.info(f"Mensaje recibido: {msg[:50]}")
            print(f"\r{msg}\n> ", end="", flush=True)
        except Exception as e:
            logging.error(f"Error al recibir mensaje: {e}")
            print("\n[Conexión cerrada por el servidor]")
            break


def handshake(conn):
    raw_len = conn.recv(4)
    n = int.from_bytes(raw_len, "big")
    pub_bytes = conn.recv(n)
    clave_publica = RSA.import_key(pub_bytes)
    encriptador = PKCS1_OAEP.new(clave_publica)
    clave_aes = get_random_bytes(32)
    aes_cifrado = encriptador.encrypt(clave_aes)
    conn.sendall(len(aes_cifrado).to_bytes(4, "big") + aes_cifrado)
    logging.info("Handshake RSA/AES realizado correctamente")
    return clave_aes


def autenticar(conn, clave_aes):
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

    enviar_msg(conn, clave_aes, accion)
    enviar_msg(conn, clave_aes, nombre)
    enviar_msg(conn, clave_aes, pwd)

    respuesta = recibir_msg(conn, clave_aes)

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
        conn.connect((server_ip, PORT_TCP))
        logging.info(f"Conectado al servidor {server_ip}:{PORT_TCP}")
    except Exception as e:
        logging.error(f"Error de conexión: {e}")
        print(f"No se pudo conectar a {server_ip}:{PORT_TCP} → {e}")
        return

    try:
        clave_aes = handshake(conn)
        print("Canal cifrado AES-256-CBC establecido")
        logging.info("Canal cifrado AES-256-CBC establecido")
    except Exception as e:
        logging.error(f"Error en handshake: {e}")
        print(f"Error en handshake: {e}")
        conn.close()
        return

    if not autenticar(conn, clave_aes):
        conn.close()
        return

    print("  Comandos disponibles:")
    print("    ALL:mensaje          → mensaje a todos")
    print("    TO:usuario:mensaje   → mensaje privado")
    print("    LIST                 → ver usuarios conectados")
    print("    EXIT                 → salir del programa\n")

    hilo = threading.Thread(target=escuchar, args=(conn, clave_aes), daemon=True)
    hilo.start()

    while True:
        try:
            texto = input("> ").strip()
            if not texto:
                continue
            texto = sanitizar_mensaje(texto)
            enviar_msg(conn, clave_aes, texto)
            logging.info(f"Mensaje enviado: {texto[:50]}")
            if texto.upper() == "EXIT":
                print("Saliendo...")
                logging.info("Cliente salió del chat")
                break
        except KeyboardInterrupt:
            try:
                enviar_msg(conn, clave_aes, "EXIT")
            except Exception:
                pass
            logging.info("Cliente cerró el programa con Ctrl+C")
            print("\nSaliendo...")
            break
        except Exception as e:
            logging.error(f"Error general: {e}")
            print(f"Error: {e}")
            break

    conn.close()
    logging.info("Conexión cerrada")


if __name__ == "__main__":
    main()
