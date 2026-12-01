"""
Port scanning - TCP connect scan and UDP scan with multi-threading
"""

import socket
import time
from dataclasses import dataclass
from typing import List, Optional, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from will.core.logging import get_logger
from will.core.config import Config
from will.models.port import Port, PortState, Protocol
from will.models.host import Host

logger = get_logger(__name__)

DEFAULT_TCP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]
DEEP_TCP_PORTS = list(range(1, 1024))
DEFAULT_UDP_PORTS = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 1900, 4500, 5353]
DEEP_UDP_PORTS = [
    53, 67, 68, 69, 111, 123, 135, 137, 138, 139, 161, 162, 177, 427,
    500, 514, 515, 520, 631, 1434, 1701, 1812, 1900, 2049, 3283, 4500, 5353, 49152,
]

TCP_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1723: "pptp",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 27017: "mongodb",
}
UDP_SERVICES = {
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 123: "ntp",
    137: "netbios-ns", 138: "netbios-dgm", 161: "snmp", 162: "snmptrap",
    500: "isakmp", 514: "syslog", 1900: "upnp", 4500: "ipsec-nat", 5353: "mdns",
}


@dataclass
class PortScanResult:
    port: int
    state: PortState
    response_time_ms: float = 0.0
    protocol: Protocol = Protocol.TCP


class PortScanner:
    """Multi-threaded TCP and UDP port scanner"""

    def __init__(self, config: Config, timeout: float = 1.0, workers: int = 50,
                 progress_callback: Optional[Callable] = None):
        self.config = config
        self.timeout = timeout
        self.workers = workers
        self.progress_callback = progress_callback
        self._stop = False

    def stop(self):
        self._stop = True

    def scan_host(self, host: Host, ports: Optional[List[int]] = None,
                  scan_type: str = "default", protocol: str = "tcp") -> List[Port]:
        self._stop = False
        if protocol == "udp":
            return self._scan_udp_ports(host, ports, scan_type)
        return self._scan_tcp_ports(host, ports, scan_type)

    def scan_multiple_hosts(self, hosts: List[Host], scan_type: str = "default",
                            protocol: str = "tcp") -> None:
        for host in hosts:
            if self._stop:
                break
            found = self.scan_host(host, scan_type=scan_type, protocol=protocol)
            if protocol == "udp":
                host.open_ports.extend(found)
            else:
                host.open_ports = found

    def _scan_tcp_ports(self, host: Host, ports: Optional[List[int]], scan_type: str) -> List[Port]:
        if ports is None:
            ports = DEEP_TCP_PORTS if scan_type == "deep" else (
                list(range(1, 65536)) if scan_type == "full" else DEFAULT_TCP_PORTS)
        open_ports: List[Port] = []
        total, completed = len(ports), 0
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            futures = {ex.submit(self._scan_tcp_port, host.ip, p): p for p in ports}
            for f in as_completed(futures):
                if self._stop:
                    break
                completed += 1
                pnum = futures[f]
                try:
                    r = f.result()
                    if r and r.state == PortState.OPEN:
                        port = Port(number=pnum, protocol=Protocol.TCP, state=PortState.OPEN,
                                    response_time_ms=int(r.response_time_ms))
                        port.service_name = TCP_SERVICES.get(pnum)
                        open_ports.append(port)
                except Exception as e:
                    logger.debug(f"TCP {host.ip}:{pnum} error: {e}")
                if self.progress_callback:
                    self.progress_callback(completed, total, len(open_ports))
        open_ports.sort(key=lambda p: p.number)
        return open_ports

    def _scan_udp_ports(self, host: Host, ports: Optional[List[int]], scan_type: str) -> List[Port]:
        if ports is None:
            ports = DEEP_UDP_PORTS if scan_type == "deep" else DEFAULT_UDP_PORTS
        open_ports: List[Port] = []
        total, completed = len(ports), 0
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            futures = {ex.submit(self._scan_udp_port, host.ip, p): p for p in ports}
            for f in as_completed(futures):
                if self._stop:
                    break
                completed += 1
                pnum = futures[f]
                try:
                    r = f.result()
                    if r and r.state == PortState.OPEN:
                        port = Port(number=pnum, protocol=Protocol.UDP, state=PortState.OPEN,
                                    response_time_ms=int(r.response_time_ms))
                        port.service_name = UDP_SERVICES.get(pnum)
                        open_ports.append(port)
                except Exception as e:
                    logger.debug(f"UDP {host.ip}:{pnum} error: {e}")
                if self.progress_callback:
                    self.progress_callback(completed, total, len(open_ports))
        open_ports.sort(key=lambda p: p.number)
        return open_ports

    def _scan_tcp_port(self, ip: str, port: int) -> PortScanResult:
        try:
            start = time.time()
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            rc = s.connect_ex((ip, port))
            elapsed = (time.time() - start) * 1000
            s.close()
            state = PortState.OPEN if rc == 0 else PortState.CLOSED
            return PortScanResult(port, state, elapsed, Protocol.TCP)
        except socket.timeout:
            return PortScanResult(port, PortState.FILTERED, 0.0, Protocol.TCP)
        except Exception:
            return PortScanResult(port, PortState.CLOSED, 0.0, Protocol.TCP)

    def _scan_udp_port(self, ip: str, port: int) -> PortScanResult:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            start = time.time()
            s.sendto(self._udp_probe(port), (ip, port))
            data, _ = s.recvfrom(1024)
            elapsed = (time.time() - start) * 1000
            if data:
                return PortScanResult(port, PortState.OPEN, elapsed, Protocol.UDP)
            return PortScanResult(port, PortState.FILTERED, 0.0, Protocol.UDP)
        except socket.timeout:
            return PortScanResult(port, PortState.FILTERED, 0.0, Protocol.UDP)
        except Exception:
            return PortScanResult(port, PortState.CLOSED, 0.0, Protocol.UDP)
        finally:
            s.close()

    def _udp_probe(self, port: int) -> bytes:
        if port in (53, 5353):
            return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
        if port == 123:
            return b"\x1b" + 47 * b"\x00"
        return b"\x00"
