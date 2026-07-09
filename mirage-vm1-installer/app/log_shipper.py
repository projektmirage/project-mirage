"""Suit le log JSON de Cowrie (output_jsonlog) et retransmet chaque ligne vers stunnel-client,
qui la chiffre et l'achemine vers stunnel-server puis l'ingestor de VM2.

L'ingestor extrait le JSON en fin de ligne quel que soit son enrobage (voir
extract_json_from_syslog() dans mirage-core-installer/app/ingestor/ingestor.py) : aucun enrobage
syslog n'est donc nécessaire ici, une ligne JSON brute terminée par un retour à la ligne suffit.
"""
import logging
import os
import socket
import time
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("log-shipper")

LOG_PATH = Path(os.getenv("COWRIE_JSON_LOG", "/cowrie-logs/cowrie.json"))
STUNNEL_HOST = os.getenv("STUNNEL_CLIENT_HOST", "stunnel-client")
STUNNEL_PORT = int(os.getenv("STUNNEL_CLIENT_PORT", "5514"))


def _connect() -> socket.socket:
    while True:
        try:
            sock = socket.create_connection((STUNNEL_HOST, STUNNEL_PORT), timeout=10)
            logger.info("Connecté à stunnel-client %s:%d", STUNNEL_HOST, STUNNEL_PORT)
            return sock
        except OSError as exc:
            logger.warning("Connexion à stunnel-client impossible (%s) — nouvelle tentative dans 5s", exc)
            time.sleep(5)


def follow(path: Path) -> None:
    while not path.exists():
        logger.info("En attente du fichier de log Cowrie : %s", path)
        time.sleep(2)

    with path.open("r") as f:
        f.seek(0, os.SEEK_END)
        sock = _connect()
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                sock.sendall(line.encode("utf-8"))
            except OSError as exc:
                logger.warning("Envoi échoué (%s) — reconnexion", exc)
                sock.close()
                sock = _connect()


if __name__ == "__main__":
    logger.info("Démarrage du log-shipper Cowrie -> stunnel-client")
    follow(LOG_PATH)
