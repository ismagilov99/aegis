"""
Vulnerability detection - external CVE DB + safe read-only service checks.
For authorized auditing of your own networks only.
"""

import re
import socket
import ssl
from typing import List, Optional, Dict, Any

from will.core.logging import get_logger
from will.core.config import Config
from will.data.loader import load_cve_db
from will.models.vulnerability import Vulnerability
from will.models.host import Host

logger = get_logger(__name__)


class VulnerabilityChecker:
    """Detects vulnerabilities via external CVE DB and safe service probes"""

    def __init__(self, config: Config, timeout: float = 3.0):
        self.config = config
        self.timeout = timeout
        db = load_cve_db()
        self.db_version = db.get("version", "unknown")
        self.signatures: List[Dict[str, str]] = db.get("signatures", [])
        self.port_hints: Dict[int, Dict[str, str]] = {
            int(k): v for k, v in db.get("port_hints", {}).items()
        }
        if not self.signatures:
            logger.warning("CVE database is empty - signature detection disabled")
        else:
            logger.debug(f"CVE DB v{self.db_version}: {len(self.signatures)} signatures, {len(self.port_hints)} port hints")

    def check_host(self, host: Host) -> List[Vulnerability]:
        vulns: List[Vulnerability] = []
        banner_text = " ".join(b.raw for b in host.banners)
        for sig in self.signatures:
            try:
                if re.search(sig["pattern"], banner_text, re.IGNORECASE):
                    vulns.append(Vulnerability(
                        title=sig["title"], severity=sig["severity"], cve_id=sig.get("cve"),
                        description=f"Matched signature: {sig['pattern']} (DB v{self.db_version})",
                        source="cve-signature-db", confidence=80,
                    ))
            except re.error as e:
                logger.debug(f"Bad signature pattern {sig.get('pattern')}: {e}")
        for p in host.open_ports:
            hint = self.port_hints.get(p.number)
            if hint:
                vulns.append(Vulnerability(
                    title=hint["title"], severity=hint["severity"],
                    description=f"Port {p.number}/{p.protocol.value} ({p.service_name or 'unknown'})",
                    source="port-risk-db", confidence=60,
                ))
        vulns.extend(self._active_checks(host))
        seen = set()
        uniq = []
        for v in vulns:
            if v.title in seen:
                continue
            seen.add(v.title)
            uniq.append(v)
        return uniq

    def _active_checks(self, host: Host) -> List[Vulnerability]:
        out: List[Vulnerability] = []
        ports = {p.number for p in host.open_ports}
        if 6379 in ports:
            v = self._redis_noauth(host.ip)
            if v:
                out.append(v)
        if 21 in ports:
            v = self._ftp_anonymous(host.ip)
            if v:
                out.append(v)
        for p in (80, 8080, 443, 8443):
            if p in ports:
                out.extend(self._http_headers(host.ip, p, tls=p in (443, 8443)))
        if 443 in ports or 8443 in ports:
            p = 443 if 443 in ports else 8443
            v = self._tls_check(host.ip, p)
            if v:
                out.append(v)
        return out

    def _conn(self, ip: str, port: int) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect((ip, port))
        return s

    def _redis_noauth(self, ip: str) -> Optional[Vulnerability]:
        try:
            s = self._conn(ip, 6379)
            try:
                s.send(b"PING\r\n")
                resp = s.recv(64).decode(errors="ignore")
                if "+PONG" in resp:
                    return Vulnerability(
                        title="Redis accessible without authentication", severity="Critical",
                        description="PING returned +PONG without AUTH",
                        source="active-probe", confidence=95)
            finally:
                s.close()
        except Exception:
            pass
        return None

    def _ftp_anonymous(self, ip: str) -> Optional[Vulnerability]:
        try:
            s = self._conn(ip, 21)
            try:
                s.recv(256)
                s.send(b"USER anonymous\r\n")
                r1 = s.recv(256).decode(errors="ignore")
                if "331" in r1:
                    s.send(b"PASS anonymous@\r\n")
                    r2 = s.recv(256).decode(errors="ignore")
                    if "230" in r2:
                        return Vulnerability(
                            title="FTP anonymous login enabled", severity="High",
                            description="Server accepted anonymous credentials",
                            source="active-probe", confidence=95)
            finally:
                s.close()
        except Exception:
            pass
        return None

    def _http_headers(self, ip: str, port: int, tls: bool) -> List[Vulnerability]:
        out: List[Vulnerability] = []
        try:
            s = self._conn(ip, port)
            try:
                if tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    s = ctx.wrap_socket(s, server_hostname=ip)
                s.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                raw = s.recv(2048).decode(errors="ignore").lower()
                missing = []
                if "x-frame-options:" not in raw:
                    missing.append("X-Frame-Options")
                if "strict-transport-security:" not in raw:
                    missing.append("HSTS")
                if "content-security-policy:" not in raw:
                    missing.append("CSP")
                if missing:
                    out.append(Vulnerability(
                        title=f"Missing security headers: {', '.join(missing)}", severity="Low",
                        description=f"HTTP service on port {port}",
                        source="active-probe", confidence=70))
            finally:
                s.close()
        except Exception:
            pass
        return out

    def _tls_check(self, ip: str, port: int) -> Optional[Vulnerability]:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip) as ss:
                    version = ss.version() or ""
                    if version in ("TLSv1", "TLSv1.1"):
                        return Vulnerability(
                            title=f"Deprecated TLS version in use: {version}", severity="Medium",
                            description="Upgrade to TLS 1.2+", source="active-probe", confidence=90)
        except Exception:
            return None
        try:
            vctx = ssl.create_default_context()
            vctx.check_hostname = False
            vctx.verify_mode = ssl.CERT_REQUIRED
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                with vctx.wrap_socket(sock, server_hostname=ip) as ss:
                    cert = ss.getpeercert() or {}
            issuer = dict(x[0] for x in cert.get("issuer", []))
            subject = dict(x[0] for x in cert.get("subject", []))
            if issuer.get("commonName") and issuer.get("commonName") == subject.get("commonName"):
                return Vulnerability(title="Self-signed TLS certificate", severity="Low",
                                     description="Certificate issuer equals subject",
                                     source="active-probe", confidence=80)
        except ssl.SSLCertVerificationError:
            return Vulnerability(title="Self-signed or untrusted TLS certificate", severity="Low",
                                 description="Chain not trusted by system store",
                                 source="active-probe", confidence=70)
        except Exception:
            pass
        return None
