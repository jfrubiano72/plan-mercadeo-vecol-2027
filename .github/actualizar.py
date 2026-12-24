"""Pone en plan.dat la versión nueva que llega cifrada en entrega.dat.

entrega.dat trae el index nuevo del tablero (sin datos), cifrado con la clave de entrega.
plan.dat trae el plan publicado, cifrado con la clave de acceso. Este guion abre los dos,
pasa el bloque de datos del plan publicado al index nuevo, lo cifra con la clave de acceso,
comprueba que abre y lo deja en plan.dat. No imprime nada del contenido ni de las claves.
"""
import gzip, os, re, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIA, ITER = b"VEC1", 310_000

def derivar(clave, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(clave.encode())

def abrir(d, clave):
    if d[:4] != MAGIA: sys.exit("Archivo sin encabezado VEC1.")
    return gzip.decompress(AESGCM(derivar(clave, d[4:20])).decrypt(d[20:32], d[32:], None))

def cerrar(h, clave):
    s, iv = os.urandom(16), os.urandom(12)
    return MAGIA + s + iv + AESGCM(derivar(clave, s)).encrypt(iv, gzip.compress(h, 9), None)

acceso, entrega = os.environ.get("PLAN_CLAVE", "").strip(), os.environ.get("ENTREGA", "").strip()
if not acceso: sys.exit("Falta el secreto PLAN_CLAVE en Settings > Secrets and variables > Actions.")
if not entrega: sys.exit("Falta el secreto ENTREGA.")
try: viejo = abrir(open("plan.dat", "rb").read(), acceso).decode()
except Exception: sys.exit("PLAN_CLAVE no abre plan.dat: revise el secreto. No se cambió nada.")
try: nuevo = abrir(open("entrega.dat", "rb").read(), entrega).decode()
except Exception: sys.exit("ENTREGA no abre entrega.dat. No se cambió nada.")
datos = next((m.group(0) for m in re.finditer(r"<script[^>]*>(.*?)</script>", viejo, re.S)
              if m.group(1).lstrip().startswith("window.__VEC__=")), None)
if not datos: sys.exit("El plan publicado no trae los datos. No se cambió nada.")
etq = re.compile(r'<script\s+src="datos\.js"\s*>\s*</script>')
if len(etq.findall(nuevo)) != 1: sys.exit("La entrega no trae una sola etiqueta datos.js.")
final = etq.sub(lambda _m: datos, nuevo)
salida = cerrar(final.encode(), acceso)
if abrir(salida, acceso).decode() != final: sys.exit("La comprobación del cifrado falló.")
open("plan.dat", "wb").write(salida)
os.remove("entrega.dat")
print(f"plan.dat actualizado: {len(final):,} bytes de HTML.")
