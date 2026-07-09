import logging
import sys
import os
from dotenv import load_dotenv
from ingestor import SyslogIngestor

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("mirage.main")


def main():
    logger.info("╔══════════════════════════════════╗")
    logger.info("║     MIRAGE-CORE  — Démarrage     ║")
    logger.info("╚══════════════════════════════════╝")

    host = os.getenv("LISTEN_HOST", "0.0.0.0")
    port = int(os.getenv("LISTEN_PORT", 514))
    proto = os.getenv("LISTEN_PROTO", "TCP").upper()

    ingestor = SyslogIngestor(host=host, port=port, proto=proto)

    try:
        ingestor.start()
    except KeyboardInterrupt:
        logger.info("Arrêt demandé par l'utilisateur.")
    finally:
        ingestor.stop()
        logger.info("MIRAGE-CORE arrêté proprement.")


if __name__ == "__main__":
    main()
