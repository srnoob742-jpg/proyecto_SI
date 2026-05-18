import socket
import threading
import json
import os
import logging
import re
from datetime import datetime
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import bcrypt

HOST = "0.0.0.0"
PORT_TCP = 5000
MAX_CLIENTES = 5
USUARIOS_DB = os.path.join(os.path.dirname(__file__), "usuarios.json")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(
            os.path.join(os.path.dirname(__file__), "server.log"),
            encoding="utf-8"
        ),
        logging.StreamHandler()
    ]
)
log = logging.getLogger("ChatServer")

clientes = {}
lock = threading.Lock()

log.info("Generando par de claves RSA-2048")
clave_rsa = RSA.generate(2048)
clave_publica = clave_rsa.publickey().export_key()
descifrador_rsa = PKCS1_OAEP.new(clave_rsa)


def cargar_usuarios():
    if not os.path.exists(USUARIOS_DB):
        return {}
    with open(USUARIOS_DB, "r", encoding="utf-8") as f:
        return json.load(f)


def guardar_usuarios(db):
    with open(USUARIOS_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2)


def registrar_usuario(nombre, pwd):
    db = cargar_usuarios()
    if nombre in db:
        return False, "El usuario ya existe"
    hashed = bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()
    db[nombre] = hashed
    guardar_usuarios(db)
    log.info("Nuevo usuario registrado: '%s'", nombre)
    return True, "OK"


def verificar_credenciales(nombre, pwd):
    db = cargar_usuarios()
    if nombre not in db:
        return False, "Usuario no encontrado"
    if not bcrypt.checkpw(pwd.encode(), db[nombre].encode()):
        return False, "Contraseña incorrecta"
    return True, "OK"


RE_NOMBRE = re.compile(r"^[a-zA-Z0-9_\-]{1,20}$")


def validar_nombre(nombre):
    if not RE_NOMBRE.match(nombre):
        return False, "Nombre inválido (solo letras, números, _ ó -, máx 20 chars)"
    return True, "OK"


def sanitizar_mensaje(texto):
    texto = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", texto)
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


def enviar_a_todos(mensaje, remitente=None):
    muertos = []
    with lock:
        for usuario, info in list(clientes.items()):
            if usuario == remitente:
                continue
            try:
                enviar_msg(info["conn"], info["clave_aes"], mensaje)
            except Exception:
                muertos.append(usuario)
        for m in muertos:
            eliminar_cliente(m)


def enviar_a_uno(destino, mensaje):
    with lock:
        if destino not in clientes:
            return False
        try:
            info = clientes[destino]
            enviar_msg(info["conn"], info["clave_aes"], mensaje)
            return True
        except Exception:
            eliminar_cliente(destino)
            return False


def eliminar_cliente(nombre):
    if nombre in clientes:
        try:
            clientes[nombre]["conn"].close()
        except Exception:
            pass
        del clientes[nombre]
        log.warning("Cliente '%s' eliminado por error de envío", nombre)


def manejar_cliente(conn, addr):
    clave_aes = None
    username = None
    registrado = False

    try:
        conn.sendall(len(clave_publica).to_bytes(4, "big") + clave_publica)
        log.info("Clave pública RSA enviada a %s", addr)

        raw_len = conn.recv(4)
        n = int.from_bytes(raw_len, "big")
        if n == 0 or n > 4096:
            raise ValueError("Longitud de clave AES inválida")
        aes_cifrado = conn.recv(n)
        clave_aes = descifrador_rsa.decrypt(aes_cifrado)
        if len(clave_aes) != 32:
            raise ValueError("Clave AES debe ser 32 bytes")

        log.info("Canal cifrado AES-256-CBC establecido con %s", addr)

        accion = recibir_msg(conn, clave_aes).strip().upper()
        if accion not in ("REGISTER", "LOGIN"):
            enviar_msg(conn, clave_aes, "ERROR:Acción desconocida")
            return

        nombre_raw = recibir_msg(conn, clave_aes).strip()
        pwd = recibir_msg(conn, clave_aes).strip()

        ok, msg = validar_nombre(nombre_raw)
        if not ok:
            enviar_msg(conn, clave_aes, f"ERROR:{msg}")
            log.warning("Nombre inválido '%s' desde %s", nombre_raw, addr)
            return

        if accion == "REGISTER":
            ok, msg = registrar_usuario(nombre_raw, pwd)
        else:
            ok, msg = verificar_credenciales(nombre_raw, pwd)

        if not ok:
            enviar_msg(conn, clave_aes, f"ERROR:{msg}")
            log.warning("Auth fallida para '%s' (%s) desde %s: %s", nombre_raw, accion, addr, msg)
            return

        with lock:
            if nombre_raw in clientes:
                enviar_msg(conn, clave_aes, "ERROR:Usuario ya conectado")
                return
            if len(clientes) >= MAX_CLIENTES:
                enviar_msg(conn, clave_aes, "ERROR:Servidor lleno")
                return
            clientes[nombre_raw] = {"conn": conn, "clave_aes": clave_aes}
            registrado = True
            username = nombre_raw

        enviar_msg(conn, clave_aes, "OK")
        log.info("'%s' autenticado (%s) desde %s", username, accion, addr)
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        enviar_a_todos(f"[{ts}] --- {username} entró al chat ---", remitente=username)

        while True:
            msg = recibir_msg(conn, clave_aes)
            msg = sanitizar_mensaje(msg.strip())
            if not msg:
                continue

            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            if msg.upper() == "EXIT":
                break

            elif msg.startswith("ALL:"):
                texto = sanitizar_mensaje(msg[4:].strip())
                if not texto:
                    enviar_msg(conn, clave_aes, "[SERVER] Mensaje vacío")
                    continue
                mensaje_final = f"[{ts}] {username}: {texto}"
                log.info("ALL | %s", mensaje_final)
                enviar_a_todos(mensaje_final, remitente=username)

            elif msg.startswith("TO:"):
                try:
                    _, destino, texto = msg.split(":", 2)
                    destino = destino.strip()
                    texto = sanitizar_mensaje(texto.strip())
                    ok_dest, _ = validar_nombre(destino)
                    if not ok_dest or not texto:
                        raise ValueError
                    enviado = enviar_a_uno(
                        destino,
                        f"[{ts}] (Privado de {username}): {texto}"
                    )
                    if not enviado:
                        enviar_msg(conn, clave_aes, f"[SERVER] '{destino}' no está conectado")
                    else:
                        log.info("PRIV | %s -> %s: %s", username, destino, texto)
                except ValueError:
                    enviar_msg(conn, clave_aes, "[SERVER] Formato: TO:usuario:mensaje")

            elif msg.startswith("LIST"):
                with lock:
                    conectados = ", ".join(clientes.keys()) or "(ninguno)"
                enviar_msg(conn, clave_aes, f"[SERVER] Conectados: {conectados}")

            else:
                enviar_msg(conn, clave_aes, "[SERVER] Usa ALL:msg | TO:usuario:msg | LIST | EXIT")

    except (ConnectionError, OSError) as e:
        log.warning("Conexión perdida con %s: %s", addr, e)
    except Exception as e:
        log.error("Error inesperado con %s: %s", addr, e)
    finally:
        with lock:
            if registrado and username in clientes:
                eliminar_cliente(username)
                log.info("'%s' desconectado.", username)
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if registrado and username:
            enviar_a_todos(f"[{ts}] --- {username} salió del chat ---")
        try:
            conn.close()
        except Exception:
            pass


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT_TCP))
    server.listen(MAX_CLIENTES)
    log.info("Servidor TCP escuchando en %s:%d (máx %d clientes)", HOST, PORT_TCP, MAX_CLIENTES)

    while True:
        try:
            conn, addr = server.accept()
            threading.Thread(target=manejar_cliente, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            log.info("Servidor detenido por el usuario")
            break
        except Exception as e:
            log.error("Error al aceptar conexión: %s", e)

    server.close()


if __name__ == "__main__":
    main()
