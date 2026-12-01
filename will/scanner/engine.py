"""Scan engine - discovery -> TCP/UDP ports -> banners -> vulnerabilities"""

import ipaddress
import time
from typing import Optional, Callable, List, Tuple

from will.core.logging import get_logger
from will.core.config import Config
from will.models.host import Host, HostStatus
from will.models.scan_result import ScanResult
from .discovery import HostDiscovery
from .ports import PortScanner
from .banners import BannerGrabber
from .vulns import VulnerabilityChecker

logger = get_logger(__name__)


class ScanEngine:
    def __init__(self, config: Config, progress_callback: Optional[Callable] = None):
        self.config = config
        self.progress_callback = progress_callback
        self.discovery = HostDiscovery(config)
        self.port_scanner = PortScanner(config, timeout=config.scanner_timeout, workers=config.scanner_workers)
        self.banner_grabber = BannerGrabber(config, timeout=config.scanner_timeout)
        self.vuln_checker = VulnerabilityChecker(config, timeout=config.scanner_timeout)
        self._stop = False

    def stop(self) -> None:
        self._stop = True
        self.port_scanner.stop()
        self.discovery.sweeper.stop()

    def scan(self, target: Optional[str] = None, scan_type: str = "default",
             grab_banners: bool = True, check_vulns: bool = True,
             scan_udp: bool = False, force: bool = False,
             progress_callback: Optional[Callable] = None) -> ScanResult:
        callback = progress_callback if progress_callback is not None else self.progress_callback
        if target is None:
            target = self.discovery.get_local_network()
        result = ScanResult(target=target, mode=self.config.mode.value)
        logger.info(f"[*] Scan started: {target} (mode={self.config.mode.display_name}, udp={scan_udp})")
        try:
            if scan_type == "full" and not force and ipaddress.ip_network(target, strict=False).num_addresses > 1:
                logger.warning("full-скан по сети отключён (слишком долго); применяю deep")
                scan_type = "deep"
        except ValueError:
            pass
        hosts = self._resolve_targets(target)
        total = len(hosts)
        for idx, host in enumerate(hosts, 1):
            if self._stop:
                break
            t0 = time.time()
            host.open_ports = self.port_scanner.scan_host(host, scan_type=scan_type, protocol="tcp")
            if grab_banners and host.open_ports:
                host.banners = self.banner_grabber.grab_host_banners(host)
                self._enrich_ports(host)
            if scan_udp:
                udp_ports = self.port_scanner.scan_host(host, scan_type=scan_type, protocol="udp")
                host.open_ports.extend(udp_ports)
                host.open_ports.sort(key=lambda p: (p.protocol.value, p.number))
            if check_vulns:
                for v in self.vuln_checker.check_host(host):
                    host.add_vulnerability(v)
            os_name, conf = self.guess_os(host.ttl)
            host.os_guess = os_name
            host.os_confidence = conf
            host.scan_duration_ms = int((time.time() - t0) * 1000)
            result.add_host(host)
            if callback:
                callback(idx, total, host.ip)
            logger.info(f"[+] {host.ip}: {len(host.open_ports)} ports, {len(host.vulnerabilities)} findings")
        result.finish()
        logger.info(f"[+] {result.summary()}")
        return result

    def _resolve_targets(self, target: str) -> List[Host]:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            logger.error(f"Invalid target: {target}")
            return []
        if net.num_addresses == 1:
            return [Host(ip=str(net.network_address), status=HostStatus.ALIVE)]
        return self.discovery.discover(target)

    def _enrich_ports(self, host: Host) -> None:
        by_port = {b.port: b for b in host.banners}
        for p in host.open_ports:
            b = by_port.get(p.number)
            if b:
                if b.service:
                    p.service_name = b.service
                if b.version:
                    p.service_version = b.version

    @staticmethod
    def guess_os(ttl: Optional[int]) -> Tuple[str, int]:
        if ttl is None:
            return "Unknown", 0
        if ttl <= 64:
            return "Linux/Unix", 70
        if ttl <= 128:
            return "Windows", 70
        if ttl <= 255:
            return "Network device", 60
        return "Unknown", 0
