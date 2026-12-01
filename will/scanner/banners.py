"""
Banner grabbing - capture and parse service banners (read-only)
"""

import socket
import ssl
import re
import time
from typing import List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from will.core.logging import get_logger
from will.core.config import Config
from will.models.banner import Banner
from will.models.host import Host

logger = get_logger(__name__)


class BannerGrabber:
    """Grabs service banners from open ports"""

    def __init__(self, config: Config, timeout: float = 3.0, workers: int = 10):
        self.config = config
        self.timeout = timeout
        self.workers = workers

    def grab_host_banners(self, host: Host) -> List[Banner]:
        banners: List[Banner] = []
        ports = [p.number for p in host.open_ports]
        if not ports:
            return banners
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            futures = {ex.submit(self.grab_banner, host.ip, p): p for p in ports}
            for f in as_completed(futures):
                try:
                    b = f.result()
                    if b:
                        banners.append(b)
                except Exception as e:
                    logger.debug(f"Banner grab error: {e}")
        banners.sort(key=lambda b: b.port)
        return banners

    def grab_banner(self, ip: str, port: int) -> Optional[Banner]:
        start = time.time()
        raw: Optional[str] = None
        try:
            if port in (80, 8080, 8000, 8888):
                raw = self._http(ip, port, tls=False)
            elif port in (443, 8443):
                raw = self._http(ip, port, tls=True)
            elif port in (21, 22, 23, 25, 110, 143, 587):
                raw = self._recv(ip, port)
            elif port == 6379:
                raw = self._redis(ip, port)
            elif port == 3306:
                raw = self._mysql(ip, port)
            else:
                raw = self._recv(ip, port, probe=b"\r\n")
        except Exception as e:
            logger.debug(f"grab_banner {ip}:{port} failed: {e}")
            return None
        if not raw:
            return None
        b = Banner(port=port, raw=raw[:500], capture_time_ms=int((time.time() - start) * 1000))
        self._parse(b)
        return b

    def _connect(self, ip: str, port: int) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect((ip, port))
        return s

    def _recv(self, ip: str, port: int, probe: Optional[bytes] = None) -> Optional[str]:
        s = self._connect(ip, port)
        try:
            if probe:
                s.send(probe)
            data = s.recv(512)
            return data.decode(errors="ignore").strip() or None
        finally:
            s.close()

    def _http(self, ip: str, port: int, tls: bool) -> Optional[str]:
        s = self._connect(ip, port)
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=ip)
            req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: SWILL-Auditor\r\n\r\n"
            s.send(req.encode())
            data = s.recv(1024).decode(errors="ignore")
            lines = [l for l in data.split("\n") if l.strip()]
            keep = [lines[0]] if lines else []
            for l in lines:
                if l.lower().startswith(("server:", "x-powered-by:")):
                    keep.append(l.strip())
            return " | ".join(keep) or None
        finally:
            try:
                s.close()
            except Exception:
                pass

    def _redis(self, ip: str, port: int) -> Optional[str]:
        s = self._connect(ip, port)
        try:
            s.send(b"INFO server\r\n")
            data = s.recv(2048).decode(errors="ignore")
            m = re.search(r"redis_version:([^\r\n]+)", data)
            if m:
                return f"Redis {m.group(1)}"
            s.send(b"PING\r\n")
            return s.recv(64).decode(errors="ignore").strip() or None
        finally:
            s.close()

    def _mysql(self, ip: str, port: int) -> Optional[str]:
        s = self._connect(ip, port)
        try:
            data = s.recv(256)
            text = data.decode(errors="ignore")
            m = re.search(r"(\d+\.\d+\.\d+[\w\-\.]*)", text)
            return f"MySQL {m.group(1)}" if m else (text.strip() or None)
        finally:
            s.close()

    def _parse(self, b: Banner) -> None:
        raw = b.raw
        if raw.startswith("SSH-"):
            b.service = "ssh"
            m = re.search(r"SSH-[\d.]+-([^\s]+)", raw)
            if m:
                b.version = m.group(1)
        elif "HTTP/" in raw:
            b.service = "https" if b.port in (443, 8443) else "http"
            m = re.search(r"Server:\s*([^\|]+)", raw, re.IGNORECASE)
            if m:
                b.version = m.group(1).strip()
        elif raw.startswith("220") and ("FTP" in raw.upper() or "vsFTPd" in raw):
            b.service = "ftp"
            m = re.search(r"\(([^)]+)\)", raw)
            if m:
                b.version = m.group(1)
        elif raw.startswith("Redis"):
            b.service = "redis"
            m = re.search(r"Redis\s+([\d.]+)", raw)
            if m:
                b.version = m.group(1)
        elif raw.startswith("MySQL"):
            b.service = "mysql"
            m = re.search(r"MySQL\s+([\d.]+)", raw)
            if m:
                b.version = m.group(1)
        elif raw.startswith(("+OK", "220")):
            b.service = "pop3" if b.port == 110 else "smtp"
