#!/usr/bin/env python3
"""Local security API for DLP, threat intelligence, DNS filtering, and explainable signals."""

from __future__ import annotations

import base64
import ipaddress
import json
import logging
import math
import os
import re
import socket
import struct
import threading
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

import yara

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("glyph.security")

MAX_REQUEST_BYTES = int(os.getenv("MAX_REQUEST_BYTES", "6291456"))
RULES_DIR = Path(os.getenv("YARA_RULES_DIR", "/app/rules"))
FEED_FILE = Path(os.getenv("THREAT_FEED_FILE", "/data/threat-hosts.txt"))
FEED_URL = os.getenv("THREAT_FEED_URL", "https://urlhaus.abuse.ch/downloads/hostfile/")
THREAT_FEED_SEED = Path(os.getenv("THREAT_FEED_SEED", "/app/threat-hosts.txt"))
THREAT_FEED_REFRESH_SECONDS = int(os.getenv("THREAT_FEED_REFRESH_SECONDS", "0"))
BEHAVIOR_STATE_FILE = Path(os.getenv("BEHAVIOR_STATE_FILE", "/data/behavior-state.json"))
MAX_BEHAVIOR_USERS = int(os.getenv("MAX_BEHAVIOR_USERS", "1000"))
CLAMAV_ENABLED = os.getenv("CLAMAV_ENABLED", "false").lower() == "true"
CLAMD_HOST = os.getenv("CLAMD_HOST", "clamav")
CLAMD_PORT = int(os.getenv("CLAMD_PORT", "3310"))
DNS_UPSTREAM = os.getenv("DNS_UPSTREAM", "1.1.1.1")
DNS_PORT = int(os.getenv("DNS_PORT", "5353"))
DNS_UPSTREAM_PORT = int(os.getenv("DNS_UPSTREAM_PORT", "53"))
DNS_MAX_WORKERS = int(os.getenv("DNS_MAX_WORKERS", "16"))
EVENTS_URL = os.getenv("EVENTS_URL", "http://control-plane:3000/internal/events")
API_KEY = os.getenv("GLYPH_INTERNAL_TOKEN", "")

CARD_PATTERN = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
AADHAAR_PATTERN = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
API_KEY_PATTERN = re.compile(
    r"(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b"
)
COMMON_SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "is.gd", "ow.ly", "rb.gy"}

# Standard Verhoeff tables for 12-digit Aadhaar-like identifier checksum verification.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

FEED_LOCK = threading.RLock()
SEED_HOSTS: set[str] = set()
BLOCKED_HOSTS: set[str] = set()
FEED_LAST_REFRESH_TS: float = 0.0

BEHAVIOR_LOCK = threading.RLock()
OBSERVATIONS: dict[str, deque[dict[str, float]]] = defaultdict(lambda: deque(maxlen=100))

METRICS_LOCK = threading.Lock()
METRICS: dict[str, int] = {
    "scans_clean": 0,
    "scans_blocked": 0,
    "dlp_detections": 0,
    "yara_matches": 0,
    "clamav_disabled": 0,
    "clamav_clean": 0,
    "clamav_infected": 0,
    "clamav_unavailable": 0,
    "dns_allowed": 0,
    "dns_blocked_feed": 0,
    "dns_blocked_tunnel": 0,
    "dns_error": 0,
    "anomalies": 0,
}


def inc_metric(name: str, amount: int = 1) -> None:
    with METRICS_LOCK:
        METRICS[name] = METRICS.get(name, 0) + amount


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def compile_yara_rules(rules_dir: Path) -> yara.Rules:
    rule_files = sorted(
        path for path in rules_dir.iterdir()
        if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
    ) if rules_dir.exists() else []
    if not rule_files:
        raise RuntimeError(f"No YARA rule files found in {rules_dir}")
    filepaths = {path.stem: str(path) for path in rule_files}
    return yara.compile(filepaths=filepaths)


try:
    YARA_RULES = compile_yara_rules(RULES_DIR)
except (yara.Error, OSError) as exc:
    raise RuntimeError(f"Unable to load required YARA rules from {RULES_DIR}: {exc}") from exc


def mask(value: str, visible: int = 4) -> str:
    compact = re.sub(r"[\s-]", "", value)
    if len(compact) <= visible:
        return "*" * len(compact)
    return "*" * (len(compact) - visible) + compact[-visible:]


def luhn_valid(value: str) -> bool:
    digits = [int(character) for character in value if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def verhoeff_valid(value: str) -> bool:
    digits = [int(character) for character in value if character.isdigit()]
    if len(digits) != 12 or digits[0] < 2:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[index % 8][digit]]
    return checksum == 0


def detect_sensitive_values(text: str) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    card_spans: list[tuple[int, int]] = []
    for match in CARD_PATTERN.finditer(text):
        raw = match.group(0)
        card_spans.append(match.span())
        if luhn_valid(raw):
            matches.append({"type": "payment_card", "masked": mask(raw)})
    for match in AADHAAR_PATTERN.finditer(text):
        if any(match.start() < end and match.end() > start for start, end in card_spans):
            continue
        raw = match.group(0)
        if verhoeff_valid(raw):
            matches.append({"type": "national_id_like", "masked": mask(raw)})
    for match in API_KEY_PATTERN.finditer(text):
        matches.append({"type": "api_key", "masked": mask(match.group(0))})
    return matches


def _read_hostfile(path: Path) -> set[str]:
    if not path.exists():
        return set()
    return {
        line.strip().lower().rstrip(".")
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def refresh_feed() -> int:
    global FEED_LAST_REFRESH_TS
    request = Request(FEED_URL, headers={"User-Agent": "Glyph-SASE/1.0"})
    with urlopen(request, timeout=10) as response:
        payload = response.read(8 * 1024 * 1024 + 1)
    if len(payload) > 8 * 1024 * 1024:
        raise ValueError("Threat feed exceeds the 8 MiB size limit")
    hosts: set[str] = set()
    for line in payload.decode("utf-8", errors="replace").splitlines():
        line = line.strip().split("#", 1)[0].strip()
        if not line:
            continue
        candidate = line.split()[-1].lower().rstrip(".")
        try:
            ipaddress.ip_address(candidate)
            continue
        except ValueError:
            pass
        if candidate.count(".") and all(
            part and part[0].isalnum() and all(char.isalnum() or char == "-" for char in part)
            for part in candidate.split(".")
        ):
            hosts.add(candidate)
    FEED_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = FEED_FILE.with_suffix(".tmp")
    temporary.write_text("\n".join(sorted(hosts)) + "\n", encoding="utf-8")
    temporary.replace(FEED_FILE)
    with FEED_LOCK:
        BLOCKED_HOSTS.clear()
        BLOCKED_HOSTS.update(SEED_HOSTS)
        BLOCKED_HOSTS.update(hosts)
        FEED_LAST_REFRESH_TS = time.time()
        return len(BLOCKED_HOSTS)


def load_feed() -> None:
    seed = _read_hostfile(THREAT_FEED_SEED)
    cached = _read_hostfile(FEED_FILE)
    with FEED_LOCK:
        SEED_HOSTS.clear()
        SEED_HOSTS.update(seed)
        BLOCKED_HOSTS.clear()
        BLOCKED_HOSTS.update(seed)
        BLOCKED_HOSTS.update(cached)


def is_threat_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    with FEED_LOCK:
        return any(host == blocked or host.endswith("." + blocked) for blocked in BLOCKED_HOSTS)


def score_url(value: str) -> dict[str, object]:
    parsed = urlparse(value)
    host = (parsed.hostname or "").lower()
    reasons: list[dict[str, object]] = []
    score = 0.0
    if parsed.scheme not in {"http", "https"} or not host:
        return {"score": 1.0, "label": "malicious", "reasons": [{"feature": "invalid_url", "weight": 1.0}]}
    labels = host.split(".")
    if len(labels) > 4:
        score += 0.18
        reasons.append({"feature": "deep_subdomain", "weight": 0.18})
    if len(host) > 60:
        score += 0.18
        reasons.append({"feature": "unusually_long_hostname", "weight": 0.18})
    if any(ord(character) > 127 for character in host) or "xn--" in host:
        score += 0.22
        reasons.append({"feature": "internationalized_hostname", "weight": 0.22})
    try:
        socket.inet_aton(host)
        score += 0.24
        reasons.append({"feature": "ipv4_literal_host", "weight": 0.24})
    except OSError:
        pass
    if host in COMMON_SHORTENERS:
        score += 0.23
        reasons.append({"feature": "url_shortener", "weight": 0.23})
    if parsed.scheme != "https":
        score += 0.12
        reasons.append({"feature": "unencrypted_http", "weight": 0.12})
    if sum(character.isdigit() for character in host) >= 5:
        score += 0.18
        reasons.append({"feature": "digit_heavy_hostname", "weight": 0.18})
    if is_threat_host(host):
        score = 1.0
        reasons.append({"feature": "known_threat_feed_match", "weight": 1.0})
    score = round(min(score, 1.0), 3)
    return {
        "score": score,
        "label": "malicious" if score >= 0.6 else "suspicious" if score >= 0.3 else "benign",
        "reasons": reasons,
    }


def load_behavior_state() -> None:
    if not BEHAVIOR_STATE_FILE.exists():
        return
    try:
        raw = json.loads(BEHAVIOR_STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return
        with BEHAVIOR_LOCK:
            OBSERVATIONS.clear()
            for user, samples in raw.items():
                if not isinstance(user, str) or not isinstance(samples, list):
                    continue
                bucket: deque[dict[str, float]] = deque(maxlen=100)
                for sample in samples[-100:]:
                    if isinstance(sample, dict):
                        bucket.append({str(k): float(v) for k, v in sample.items()})
                OBSERVATIONS[user] = bucket
    except (OSError, ValueError, TypeError) as exc:
        logger.warning("Could not load behavior baseline state: %s", exc)


def _persist_behavior_state() -> None:
    try:
        BEHAVIOR_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        snapshot = {user: list(samples) for user, samples in OBSERVATIONS.items()}
        temporary = BEHAVIOR_STATE_FILE.with_suffix(".tmp")
        temporary.write_text(json.dumps(snapshot, separators=(",", ":")), encoding="utf-8")
        temporary.replace(BEHAVIOR_STATE_FILE)
    except OSError as exc:
        logger.warning("Could not persist behavior baseline state: %s", exc)


def score_behavior(user: str, features: dict[str, object]) -> dict[str, object]:
    numeric: dict[str, float] = {}
    for key in ("requests_per_minute", "unique_domains", "denied_rate", "alerts_per_hour"):
        try:
            numeric[key] = float(features.get(key, 0))
        except (TypeError, ValueError):
            raise ValueError(f"Feature {key} must be numeric") from None
    if any(not math.isfinite(value) or value < 0 for value in numeric.values()):
        raise ValueError("Behavior features must be finite non-negative numbers")

    with BEHAVIOR_LOCK:
        if user not in OBSERVATIONS and len(OBSERVATIONS) >= MAX_BEHAVIOR_USERS:
            oldest_key = next(iter(OBSERVATIONS))
            del OBSERVATIONS[oldest_key]
        samples = OBSERVATIONS[user]
        anomalous: list[dict[str, object]] = []
        if len(samples) >= 5:
            for key, value in numeric.items():
                prior = [sample.get(key, 0.0) for sample in samples]
                mean = sum(prior) / len(prior)
                variance = sum((sample - mean) ** 2 for sample in prior) / len(prior)
                deviation = math.sqrt(variance)
                if value > mean + max(3 * deviation, 3.0):
                    anomalous.append(
                        {"feature": key, "value": value, "baseline_mean": round(mean, 3)}
                    )
        if not anomalous:
            samples.append(numeric)
            _persist_behavior_state()
        sample_count = len(samples)
    if anomalous:
        inc_metric("anomalies")
    return {
        "user": user,
        "anomaly": bool(anomalous),
        "reasons": anomalous,
        "baseline_samples": sample_count,
    }


def yara_matches(payload: bytes) -> list[str]:
    try:
        return [match.rule for match in YARA_RULES.match(data=payload)]
    except yara.Error as exc:
        logger.error("YARA scan failed: %s", exc)
        raise


def parse_clamav_response(response: str) -> tuple[str, str | None]:
    cleaned = response.rstrip("\0").strip()
    if cleaned.endswith(" OK"):
        return "clean", None
    if cleaned.endswith(" FOUND"):
        sig = cleaned[: -len(" FOUND")].strip()
        if ":" in sig:
            sig = sig.split(":", 1)[1].strip()
        return "infected", sig or "unknown"
    if cleaned.endswith(" ERROR"):
        raise RuntimeError("ClamAV scan failed")
    raise RuntimeError(f"ClamAV returned an invalid scan result: {cleaned!r}")


def clamav_scan(payload: bytes, timeout: float = 2.0) -> tuple[str, str | None]:
    if not CLAMAV_ENABLED:
        return "disabled", None
    with socket.create_connection((CLAMD_HOST, CLAMD_PORT), timeout=timeout) as connection:
        connection.settimeout(timeout)
        connection.sendall(b"zINSTREAM\0")
        view = memoryview(payload)
        for offset in range(0, len(view), 65536):
            chunk = view[offset : offset + 65536]
            connection.sendall(struct.pack("!I", len(chunk)))
            connection.sendall(chunk)
        connection.sendall(struct.pack("!I", 0))
        response = connection.recv(4096).decode("utf-8", errors="replace")
    return parse_clamav_response(response)


def emit_event(event: dict[str, object]) -> None:
    if not API_KEY:
        logger.warning("GLYPH_INTERNAL_TOKEN is unset; security event not published")
        return
    if not EVENTS_URL:
        logger.error("EVENTS_URL is unset; security event was not published")
        return
    body = json.dumps(event, separators=(",", ":")).encode("utf-8")
    request = Request(
        EVENTS_URL,
        data=body,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {API_KEY}"},
        method="POST",
    )
    with urlopen(request, timeout=2):
        pass


def render_metrics() -> bytes:
    with FEED_LOCK:
        feed_count = len(BLOCKED_HOSTS)
        last_refresh = FEED_LAST_REFRESH_TS
    with METRICS_LOCK:
        m = dict(METRICS)
    lines = [
        f"glyph_security_feed_hosts {feed_count}",
        f"glyph_security_feed_last_refresh_timestamp_seconds {last_refresh:.3f}",
        f'glyph_security_scans_total{{outcome="clean"}} {m["scans_clean"]}',
        f'glyph_security_scans_total{{outcome="blocked"}} {m["scans_blocked"]}',
        f'glyph_security_dlp_detections_total {m["dlp_detections"]}',
        f'glyph_security_yara_matches_total {m["yara_matches"]}',
        f'glyph_security_clamav_scans_total{{status="disabled"}} {m["clamav_disabled"]}',
        f'glyph_security_clamav_scans_total{{status="clean"}} {m["clamav_clean"]}',
        f'glyph_security_clamav_scans_total{{status="infected"}} {m["clamav_infected"]}',
        f'glyph_security_clamav_scans_total{{status="unavailable"}} {m["clamav_unavailable"]}',
        f'glyph_security_dns_queries_total{{outcome="allowed"}} {m["dns_allowed"]}',
        f'glyph_security_dns_queries_total{{outcome="blocked_feed"}} {m["dns_blocked_feed"]}',
        f'glyph_security_dns_queries_total{{outcome="blocked_tunnel"}} {m["dns_blocked_tunnel"]}',
        f'glyph_security_dns_queries_total{{outcome="error"}} {m["dns_error"]}',
        f'glyph_security_anomalies_total {m["anomalies"]}',
    ]
    return ("\n".join(lines) + "\n").encode("ascii")


class SecurityHandler(BaseHTTPRequestHandler):
    server_version = "GlyphSecurity/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        logger.info("security API: " + fmt, *args)

    def _json(self, status: int, body: object) -> None:
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def _authorized(self) -> bool:
        if not API_KEY:
            return False
        supplied = self.headers.get("Authorization", "")
        return supplied == f"Bearer {API_KEY}"

    def _body(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("Request body exceeds the configured size limit")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object")
        return value

    def do_GET(self) -> None:
        route = urlparse(self.path)
        if route.path == "/health":
            with FEED_LOCK:
                feed_hosts = len(BLOCKED_HOSTS)
            self._json(200, {"status": "ok", "feed_hosts": feed_hosts, "clamav_enabled": CLAMAV_ENABLED})
            return
        if route.path == "/threat/check":
            if not self._authorized():
                self._json(401, {"error": "unauthorized"})
                return
            host = parse_qs(route.query).get("host", [""])[0].lower()
            blocked = is_threat_host(host)
            self._json(200, {"blocked": blocked})
            return
        if route.path == "/metrics":
            body = render_metrics()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        route = urlparse(self.path).path
        if route in {"/scan", "/score", "/anomalies", "/feeds/refresh"} and not self._authorized():
            self._json(401, {"error": "unauthorized"})
            return
        try:
            body = self._body()
            if route == "/scan":
                encoded = body.get("content_base64")
                if encoded is not None:
                    payload = base64.b64decode(str(encoded), validate=True)
                    if len(payload) > MAX_REQUEST_BYTES:
                        raise ValueError("Scanned content exceeds the size limit")
                    text = payload.decode("utf-8", errors="replace")
                else:
                    text = str(body.get("text", ""))
                    payload = text.encode("utf-8")
                dlp = detect_sensitive_values(text)
                matches = yara_matches(payload)
                clamav = "disabled"
                malware: str | None = None
                if CLAMAV_ENABLED:
                    try:
                        clamav, malware = clamav_scan(payload)
                    except (OSError, RuntimeError, TimeoutError) as exc:
                        clamav = "unavailable"
                        logger.warning("ClamAV scan unavailable: %s", exc)
                inc_metric(f"clamav_{clamav}")
                if dlp:
                    inc_metric("dlp_detections", len(dlp))
                if matches:
                    inc_metric("yara_matches", len(matches))
                blocked = bool(dlp or matches or clamav == "infected")
                inc_metric("scans_blocked" if blocked else "scans_clean")
                result = {
                    "dlp": dlp,
                    "yara_matches": matches,
                    "clamav": clamav,
                    "malware": malware,
                    "blocked": blocked,
                }
                if blocked:
                    emit_event(
                        {
                            "type": "security_detection",
                            "detections": dlp,
                            "yara_rules": matches,
                            "clamav": clamav,
                            "malware": malware,
                            "timestamp": utc_now_iso(),
                        }
                    )
                self._json(200, result)
                return
            if route == "/score":
                result = score_url(str(body.get("url", "")))
                self._json(200, result)
                return
            if route == "/anomalies":
                user = str(body.get("user", "")).strip()
                if not user or len(user) > 256:
                    raise ValueError("A valid user identifier is required")
                features = body.get("features")
                if not isinstance(features, dict):
                    raise ValueError("Behavior features must be a JSON object")
                result = score_behavior(user, features)
                if result["anomaly"]:
                    emit_event({"type": "behavior_anomaly", **result, "timestamp": utc_now_iso()})
                self._json(200, result)
                return
            if route == "/feeds/refresh":
                count = refresh_feed()
                self._json(200, {"loaded_hosts": count})
                return
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._json(400, {"error": str(exc)})
            return
        except (OSError, RuntimeError, yara.Error) as exc:
            logger.exception("security operation failed")
            self._json(503, {"error": str(exc)})
            return
        self._json(404, {"error": "not_found"})


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {character: value.count(character) for character in set(value)}
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


class DNSFilter:
    def __init__(self, upstream: str = DNS_UPSTREAM, port: int = DNS_UPSTREAM_PORT):
        self.upstream = upstream
        self.port = port

    @staticmethod
    def suspicious_name(host: str) -> str | None:
        labels = [label for label in host.lower().rstrip(".").split(".") if label]
        if not labels:
            return "invalid_query_name"
        for label in labels[:-1]:
            if len(label) > 50:
                return "oversized_dns_label"
            if len(label) >= 24 and _entropy(label) > 4.1:
                return "high_entropy_dns_label"
        return None

    def handle(
        self, packet: bytes, address: tuple[str, int], client: socket.socket
    ) -> None:
        from dnslib import DNSRecord

        request = DNSRecord.parse(packet)
        hostname = str(request.q.qname).rstrip(".").lower()
        reason = self.suspicious_name(hostname)
        if reason:
            response = request.reply()
            response.header.rcode = 5
            client.sendto(response.pack(), address)
            inc_metric("dns_blocked_tunnel")
            emit_event(
                {"type": "dns_detection", "host": hostname, "reason": reason, "timestamp": utc_now_iso()}
            )
            return
        query = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            query.settimeout(3)
            query.sendto(packet, (self.upstream, self.port))
            reply, _ = query.recvfrom(65535)
        finally:
            query.close()
        client.sendto(reply, address)
        inc_metric("dns_allowed")


class DNSHandler:
    def __init__(self, resolver: DNSFilter):
        self.resolver = resolver

    def handle(self, packet: bytes, address: tuple[str, int], client: socket.socket) -> None:
        from dnslib import DNSRecord

        try:
            request = DNSRecord.parse(packet)
            host = str(request.q.qname).rstrip(".").lower()
            if is_threat_host(host):
                response = request.reply()
                response.header.rcode = 5
                client.sendto(response.pack(), address)
                inc_metric("dns_blocked_feed")
                emit_event(
                    {"type": "dns_detection", "host": host, "reason": "threat_feed", "timestamp": utc_now_iso()}
                )
                return
            self.resolver.handle(packet, address, client)
        except (OSError, ValueError, struct.error) as exc:
            inc_metric("dns_error")
            logger.warning("DNS query failed: %s", exc)


class DNSUDPServer:
    def __init__(self, host: str = "0.0.0.0", port: int = DNS_PORT, max_workers: int = DNS_MAX_WORKERS):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((host, port))
        self.handler = DNSHandler(DNSFilter())
        self.pool = ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="glyph-dns")

    def serve_forever(self) -> None:
        logger.info("DNS filter listening on UDP port %d", self.socket.getsockname()[1])
        try:
            while True:
                packet, address = self.socket.recvfrom(65535)
                self.pool.submit(self.handler.handle, packet, address, self.socket)
        finally:
            self.pool.shutdown(wait=False)


def serve_dns() -> None:
    DNSUDPServer().serve_forever()


def _feed_refresh_loop(interval: int) -> None:
    while True:
        time.sleep(interval)
        try:
            count = refresh_feed()
            logger.info("Scheduled threat-feed refresh loaded %d hosts", count)
        except Exception as exc:
            logger.warning("Scheduled threat-feed refresh failed: %s", exc)


def main() -> None:
    load_feed()
    load_behavior_state()
    if THREAT_FEED_REFRESH_SECONDS > 0:
        threading.Thread(
            target=_feed_refresh_loop,
            args=(THREAT_FEED_REFRESH_SECONDS,),
            daemon=True,
            name="glyph-feed-refresh",
        ).start()
    if os.getenv("DNS_ENABLED", "true").lower() == "true":
        threading.Thread(target=serve_dns, daemon=True, name="glyph-dns").start()
    host = os.getenv("SECURITY_LISTEN_ADDR", "0.0.0.0")
    port = int(os.getenv("SECURITY_PORT", "8090"))
    server = ThreadingHTTPServer((host, port), SecurityHandler)
    server.daemon_threads = True
    logger.info("security API listening on %s:%d (clamav_enabled=%s)", host, port, CLAMAV_ENABLED)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
