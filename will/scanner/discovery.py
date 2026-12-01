"""
Host discovery - ping sweep and network reconnaissance
"""

import platform
import subprocess
import socket
import ipaddress
from dataclasses import dataclass
from typing import List, Optional, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from will.core.logging import get_logger
from will.core.config import Config
from will.models.host import Host, HostStatus

logger = get_logger(__name__)


def _ping_args(ip: str, timeout: float):
    sec = max(1, int(timeout))
    sysname = platform.system()
    if sysname == "Windows":
        return ["ping", "-n", "1", "-w", str(sec * 1000), ip]
    if sysname == "Darwin":
        return ["ping", "-c", "1", "-W", str(sec * 1000), ip]
    return ["ping", "-c", "1", "-W", str(sec), ip]


@dataclass
class PingResult:
    """Result of a ping operation"""
    ip: str
    alive: bool
    ttl: Optional[int] = None
    response_time_ms: float = 0.0
    method: str = "icmp"  # icmp, arp, tcp


class PingSweeper:
    """Performs ping sweep across a network range"""
    
    def __init__(
        self,
        config: Config,
        timeout: float = 1.0,
        workers: int = 20,
        progress_callback: Optional[Callable] = None,
    ):
        self.config = config
        self.timeout = timeout
        self.workers = workers
        self.progress_callback = progress_callback
        self._stop = False
    
    def stop(self):
        """Stop the sweep"""
        self._stop = True
    
    def sweep(
        self,
        target: str,
        method: str = "icmp",
    ) -> List[PingResult]:
        """Sweep network and find alive hosts
        
        Args:
            target: Network in CIDR format (e.g., "192.168.1.0/24")
            method: Sweep method - "icmp", "arp", "tcp"
        
        Returns:
            List of PingResult for alive hosts
        """
        self._stop = False
        results = []
        
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError as e:
            logger.error(f"Invalid network: {target} - {e}")
            return results
        
        hosts = list(network.hosts())
        total = len(hosts)
        logger.info(f"[*] Starting {method} sweep on {target} ({total} hosts)")
        
        completed = 0
        with ThreadPoolExecutor(max_workers=self.workers) as executor:
            future_to_ip = {
                executor.submit(self._ping_host, str(ip), method): str(ip)
                for ip in hosts
            }
            
            for future in as_completed(future_to_ip):
                if self._stop:
                    break
                ip = future_to_ip[future]
                completed += 1
                
                try:
                    result = future.result()
                    if result and result.alive:
                        results.append(result)
                        logger.debug(f"[+] Host alive: {ip}")
                except Exception as e:
                    logger.debug(f"[-] Error pinging {ip}: {e}")
                
                if self.progress_callback:
                    self.progress_callback(completed, total, len(results))
        
        logger.info(f"[+] Sweep complete. Found {len(results)} alive hosts")
        return results
    
    def _ping_host(self, ip: str, method: str) -> Optional[PingResult]:
        """Ping a single host"""
        if method == "icmp":
            return self._ping_icmp(ip)
        elif method == "arp":
            return self._ping_arp(ip)
        elif method == "tcp":
            return self._ping_tcp(ip)
        return None
    
    def _ping_icmp(self, ip: str) -> Optional[PingResult]:
        """ICMP ping using system ping command"""
        try:
            result = subprocess.run(
                _ping_args(ip, self.timeout),
                capture_output=True,
                text=True,
                timeout=self.timeout + 1,
            )
            
            if result.returncode == 0:
                ttl = None
                for line in result.stdout.split('\n'):
                    if 'ttl=' in line.lower():
                        try:
                            ttl = int(line.lower().split('ttl=')[1].split()[0])
                        except (IndexError, ValueError):
                            pass
                
                response_time = 0.0
                for line in result.stdout.split('\n'):
                    if 'time=' in line.lower():
                        try:
                            time_str = line.lower().split('time=')[1].split()[0]
                            response_time = float(time_str.replace('ms', ''))
                        except (IndexError, ValueError):
                            pass
                
                return PingResult(
                    ip=ip,
                    alive=True,
                    ttl=ttl,
                    response_time_ms=response_time,
                    method="icmp",
                )
        except (subprocess.TimeoutExpired, subprocess.SubprocessError, Exception):
            pass
        return PingResult(ip=ip, alive=False, method="icmp")
    
    def _ping_arp(self, ip: str) -> Optional[PingResult]:
        """ARP ping (requires root for raw sockets, fallback to ping)"""
        # For non-root environments, fall back to ICMP
        return self._ping_icmp(ip)
    
    def _ping_tcp(self, ip: str, port: int = 80) -> Optional[PingResult]:
        """TCP ping - try to connect to common ports"""
        ports_to_try = [80, 443, 22, 53]
        for p in ports_to_try:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, p))
                sock.close()
                if result == 0:
                    return PingResult(ip=ip, alive=True, method="tcp")
            except Exception:
                continue
        return PingResult(ip=ip, alive=False, method="tcp")


OUI = {
    "a0:f3:c1": "TP-Link", "14:cc:20": "TP-Link", "50:c7:bf": "TP-Link",
    "64:09:80": "Xiaomi", "9c:99:a0": "Xiaomi",
    "00:e0:fc": "Huawei", "48:db:50": "Huawei",
    "a4:83:e7": "Apple", "3c:22:fb": "Apple",
    "94:35:0a": "Samsung", "3c:6a:a7": "Intel",
}


class HostDiscovery:
    """High-level host discovery orchestrator"""
    
    def __init__(self, config: Config):
        self.config = config
        self.sweeper = PingSweeper(
            config=config,
            timeout=config.scanner_timeout,
            workers=config.scanner_workers,
        )
    
    def discover(
        self,
        target: str,
        method: str = "icmp",
    ) -> List[Host]:
        """Discover hosts in a network
        
        Args:
            target: Network in CIDR format
            method: Discovery method
        
        Returns:
            List of Host objects
        """
        ping_results = self.sweeper.sweep(target, method)
        
        hosts = []
        for pr in ping_results:
            if pr.alive:
                host = Host(
                    ip=pr.ip,
                    ttl=pr.ttl,
                    status=HostStatus.ALIVE,
                )
                # Try to get hostname
                host.hostname = self._get_hostname(pr.ip)
                host.mac = self._get_mac(pr.ip)
                host.vendor = self._vendor(host.mac)
                hosts.append(host)
        
        return hosts
    
    def _get_hostname(self, ip: str) -> Optional[str]:
        """Get hostname via reverse DNS"""
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.5)
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return None
        finally:
            socket.setdefaulttimeout(old)
    
    def _get_mac(self, ip: str) -> Optional[str]:
        """Get MAC address from ARP table"""
        try:
            with open('/proc/net/arp', 'r') as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4 and parts[0] == ip:
                        mac = parts[3]
                        if mac != "00:00:00:00:00:00":
                            return mac
        except (OSError, FileNotFoundError):
            pass
        return None
    
    def _vendor(self, mac):
        if not mac:
            return "Unknown"
        return OUI.get(mac.lower()[:8], "Unknown")

    def get_local_network(self) -> str:
        """Auto-detect local network CIDR"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return f"{'.'.join(ip.split('.')[:3])}.0/24"
        except Exception:
            return "192.168.1.0/24"
