import json
import logging
import os
import re
import socketserver
import threading
from datetime import datetime, timezone
from typing import Optional

from database import DatabaseManager
from osint import OsintEnricher
from scoring import ThreatScorer

logger = logging.getLogger("mirage.ingestor")

# ── Filtrage IP source ────────────────────────────────────────────────────────
# Seule l'IP de VM1 (sensor Cowrie) est autorisée à envoyer des syslog.
# Obligatoire via la variable d'environnement ALLOWED_SYSLOG_SOURCE (toujours fournie par
# docker-compose.yml.j2) — pas de valeur par défaut : on refuse tout plutôt que de retomber
# sur une IP arbitraire si la variable est absente.
_ALLOWED_SYSLOG_SOURCE: str = os.environ["ALLOWED_SYSLOG_SOURCE"]


def _is_allowed_source(client_ip: str) -> bool:
    """Renvoie True si l'IP est autorisée comme source syslog."""
    return client_ip == _ALLOWED_SYSLOG_SOURCE


COWRIE_EVENTS_OF_INTEREST = {
    "cowrie.login.success",
    "cowrie.login.failed",
    "cowrie.command.input",
    "cowrie.session.connect",
    "cowrie.session.closed",
    "cowrie.direct-tcpip.request",
}

JSON_PATTERN = re.compile(r"(\{.*\})\s*$", re.DOTALL)


def extract_json_from_syslog(raw: str) -> Optional[dict]:
    match = JSON_PATTERN.search(raw)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        logger.debug("JSON invalide : %s — %s", raw[:120], exc)
        return None


def process_event(raw_message: str, db: DatabaseManager, osint: OsintEnricher, scorer: ThreatScorer):
    event = extract_json_from_syslog(raw_message)
    if event is None:
        return

    event_id = event.get("eventid", "")
    if event_id not in COWRIE_EVENTS_OF_INTEREST:
        return

    src_ip = event.get("src_ip")
    if not src_ip:
        logger.warning("Événement sans src_ip, ignoré : %s", event_id)
        return

    logger.info("→ Événement reçu | type=%s | ip=%s", event_id, src_ip)

    osint_data = osint.enrich(src_ip)
    score, threat_level, score_breakdown = scorer.compute(event, osint_data)

    logger.info(
        "  ↳ Score=%d | Niveau=%s | IP=%s | Pays=%s",
        score, threat_level, src_ip, osint_data.get("country", "?"),
    )

    record = {
        "timestamp": event.get("timestamp", datetime.now(timezone.utc).isoformat()),
        "ip_address": src_ip,
        "username_tried": event.get("username", None),
        "password_tried": event.get("password", None),
        "event_id": event_id,
        "session": event.get("session", None),
        "input_command": event.get("input", None),
        "dst_port": event.get("dst_port", None),
        "country": osint_data.get("country"),
        "org": osint_data.get("org"),
        "isp": osint_data.get("isp"),
        "shodan_tags": osint_data.get("tags"),
        "open_ports": osint_data.get("open_ports"),
        "shodan_vulns": osint_data.get("vulns"),
        "osint_raw": json.dumps(osint_data),
        "threat_score": score,
        "threat_level": threat_level,
        "score_breakdown": json.dumps(score_breakdown),
    }

    db.insert_attack(record)


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client_ip = self.client_address[0]
        if not _is_allowed_source(client_ip):
            logger.warning("Source UDP non autorisée rejetée : %s (attendu : %s)", client_ip, _ALLOWED_SYSLOG_SOURCE)
            return
        data: bytes = self.request[0]
        try:
            raw = data.decode("utf-8", errors="replace").strip()
        except Exception:
            return
        process_event(raw, self.server.db, self.server.osint, self.server.scorer)


class _TCPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        client_ip = self.client_address[0]
        if not _is_allowed_source(client_ip):
            logger.warning("Source TCP non autorisée rejetée : %s (attendu : %s)", client_ip, _ALLOWED_SYSLOG_SOURCE)
            return
        for raw_bytes in self.rfile:
            raw = raw_bytes.decode("utf-8", errors="replace").strip()
            if raw:
                process_event(raw, self.server.db, self.server.osint, self.server.scorer)


class _MirageUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler, db, osint, scorer):
        self.db = db
        self.osint = osint
        self.scorer = scorer
        super().__init__(server_address, handler)


class _MirageTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler, db, osint, scorer):
        self.db = db
        self.osint = osint
        self.scorer = scorer
        super().__init__(server_address, handler)


class SyslogIngestor:
    def __init__(self, host: str = "0.0.0.0", port: int = 514, proto: str = "TCP"):
        self.host = host
        self.port = port
        self.proto = proto.upper()

        self.db = DatabaseManager()
        self.osint = OsintEnricher()
        self.scorer = ThreatScorer()

        self._server = None
        self._thread = None

    def start(self):
        self.db.connect()
        self.db.init_schema()

        if self.proto == "UDP":
            self._server = _MirageUDPServer(
                (self.host, self.port), _UDPHandler,
                self.db, self.osint, self.scorer
            )
        else:
            self._server = _MirageTCPServer(
                (self.host, self.port), _TCPHandler,
                self.db, self.osint, self.scorer
            )

        logger.info("Écoute %s sur %s:%d — en attente de logs Cowrie…", self.proto, self.host, self.port)

        self._thread = threading.Thread(
            target=self._server.serve_forever,
            daemon=True,
            name="syslog-server"
        )
        self._thread.start()
        self._thread.join()

    def stop(self):
        if self._server:
            self._server.shutdown()
        self.db.close()
