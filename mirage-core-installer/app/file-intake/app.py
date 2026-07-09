"""Point d'entrée du canal 'exfiltration' : reçoit en mTLS les fichiers uploadés par les
attaquants sur VM1 (poussés par app/file_pusher.py côté sensor) et les dépose dans le
dossier surveillé par vt-scanner. Aucune modification de vt_scanner.py n'est nécessaire :
il surveille déjà DOWNLOADS_DIR via watchdog (voir app/vt-scanner/vt_scanner.py).

L'authentification du client se fait par certificat mTLS (même PKI que stunnel-server,
généré par scripts/generate_pki.sh) — pas de mot de passe applicatif supplémentaire.
"""
import hashlib
import os
import ssl
from pathlib import Path

from flask import Flask, abort, request

DOWNLOADS_DIR = Path(os.getenv("DOWNLOADS_PATH", "/data/downloads"))
MAX_FILE_SIZE = 32 * 1024 * 1024  # cohérent avec la limite déjà appliquée par vt_scanner.py

app = Flask(__name__)


@app.post("/upload")
def upload():
    file = request.files.get("file")
    if file is None:
        abort(400, "champ 'file' manquant")

    data = file.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        abort(413, "fichier trop volumineux")
    if len(data) == 0:
        abort(400, "fichier vide")

    file_hash = hashlib.sha256(data).hexdigest()
    dest = DOWNLOADS_DIR / file_hash
    if dest.exists():
        return {"status": "already_exists", "hash": file_hash}, 200

    # Écriture atomique (tmp + rename) pour que le watchdog de vt_scanner ne voie jamais
    # un fichier partiellement écrit.
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(data)
    tmp.rename(dest)

    return {"status": "stored", "hash": file_hash}, 201


@app.get("/healthz")
def healthz():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="/pki/server.crt", keyfile="/pki/server.key")
    ctx.load_verify_locations(cafile="/pki/ca.crt")
    ctx.verify_mode = ssl.CERT_REQUIRED
    app.run(host="0.0.0.0", port=8443, ssl_context=ctx)
