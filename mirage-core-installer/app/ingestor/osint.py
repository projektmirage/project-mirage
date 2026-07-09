import logging
import os
import time
from typing import Any

logger = logging.getLogger("mirage.osint")

CACHE_TTL = int(os.getenv("OSINT_CACHE_TTL", 3600))

_PRIVATE_PREFIXES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
    "172.30.", "172.31.", "192.168.", "127.", "::1",
)


def _is_private(ip: str) -> bool:
    return any(ip.startswith(pfx) for pfx in _PRIVATE_PREFIXES)


class OsintEnricher:
    def __init__(self):
        self._api_key = os.getenv("SHODAN_API_KEY", "")
        self._client = None
        self._cache: dict[str, dict] = {}
        self._init_shodan()

    def _init_shodan(self):
        if not self._api_key:
            logger.warning("SHODAN_API_KEY non définie — enrichissement OSINT désactivé.")
            return
        try:
            import shodan
            self._client = shodan.Shodan(self._api_key)
            logger.info("Client Shodan initialisé avec succès.")
        except ImportError:
            logger.error("Package 'shodan' non installé. Lancez : pip install shodan")

    def _get_cached(self, ip: str) -> dict | None:
        entry = self._cache.get(ip)
        if entry and (time.time() - entry["ts"]) < CACHE_TTL:
            logger.debug("Cache hit pour %s", ip)
            return entry["data"]
        return None

    def _set_cache(self, ip: str, data: dict):
        self._cache[ip] = {"data": data, "ts": time.time()}

    def enrich(self, ip: str) -> dict[str, Any]:
        base = {
            "ip": ip,
            "country": None,
            "country_code": None,
            "city": None,
            "org": None,
            "isp": None,
            "tags": [],
            "open_ports": [],
            "vulns": [],
            "hostnames": [],
            "last_update": None,
            "source": "error",
        }

        if _is_private(ip):
            base["source"] = "private"
            return base

        cached = self._get_cached(ip)
        if cached:
            cached["source"] = "cache"
            return cached

        if self._client is None:
            base["source"] = "disabled"
            return base

        try:
            result = self._client.host(ip)
            data = self._parse_shodan(ip, result)
            self._set_cache(ip, data)
            return data
        except Exception as exc:
            exc_name = type(exc).__name__
            if "APIError" in exc_name or "No information available" in str(exc):
                logger.info("Shodan : aucune donnée pour %s", ip)
            else:
                logger.warning("Erreur Shodan pour %s : %s — %s", ip, exc_name, exc)
            base["source"] = "error"
            self._set_cache(ip, base)
            return base

    @staticmethod
    def _parse_shodan(ip: str, result: dict) -> dict:
        open_ports = list({svc.get("port") for svc in result.get("data", []) if svc.get("port")})
        open_ports.sort()

        vulns: list[str] = []
        for svc in result.get("data", []):
            vulns.extend(svc.get("vulns", {}).keys())
        vulns = list(set(vulns))

        return {
            "ip": ip,
            "country": result.get("country_name"),
            "country_code": result.get("country_code"),
            "city": result.get("city"),
            "org": result.get("org"),
            "isp": result.get("isp"),
            "tags": result.get("tags", []),
            "open_ports": open_ports,
            "vulns": vulns,
            "hostnames": result.get("hostnames", []),
            "last_update": result.get("last_update"),
            "source": "shodan",
        }
