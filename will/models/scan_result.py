"""
ScanResult model - represents a complete scan result
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

from .host import Host


@dataclass
class ScanResult:
    """Represents the complete result of a network scan"""
    
    # Required
    target: str
    start_time: datetime = field(default_factory=datetime.now)
    
    # Results
    hosts: List[Host] = field(default_factory=list)
    
    # Metadata
    scan_id: Optional[str] = None
    mode: str = "core"  # core, tactical, strategic
    duration_seconds: float = 0.0
    
    # Statistics
    total_hosts_scanned: int = 0
    total_ports_scanned: int = 0
    total_open_ports: int = 0
    total_vulnerabilities: int = 0
    
    # Quality metrics
    avg_risk_score: float = 0.0
    high_risk_hosts: int = 0
    
    # Errors
    errors: List[str] = field(default_factory=list)
    
    def __post_init__(self):
        """Calculate statistics"""
        if self.scan_id is None:
            self.scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    def add_host(self, host: Host) -> None:
        """Add a host to the scan result"""
        self.hosts.append(host)
        self._update_stats()
    
    def _update_stats(self) -> None:
        """Update scan statistics"""
        self.total_hosts_scanned = len(self.hosts)
        self.total_open_ports = sum(len(h.open_ports) for h in self.hosts)
        self.total_vulnerabilities = sum(len(h.vulnerabilities) for h in self.hosts)
        self.high_risk_hosts = sum(1 for h in self.hosts if h.risk_level in ("High", "Critical"))
        
        if self.hosts:
            self.avg_risk_score = sum(h.risk_score for h in self.hosts) / len(self.hosts)
    
    def finish(self) -> None:
        """Mark scan as finished and calculate final stats"""
        self.duration_seconds = (datetime.now() - self.start_time).total_seconds()
        self._update_stats()
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "mode": self.mode,
            "start_time": self.start_time.isoformat(),
            "duration_seconds": self.duration_seconds,
            "hosts": [h.to_dict() for h in self.hosts],
            "statistics": {
                "total_hosts_scanned": self.total_hosts_scanned,
                "total_ports_scanned": self.total_ports_scanned,
                "total_open_ports": self.total_open_ports,
                "total_vulnerabilities": self.total_vulnerabilities,
                "avg_risk_score": round(self.avg_risk_score, 2),
                "high_risk_hosts": self.high_risk_hosts,
            },
            "errors": self.errors,
        }
    
    def summary(self) -> str:
        """Get a human-readable summary"""
        return (
            f"Scan {self.scan_id}: {len(self.hosts)} hosts, "
            f"{self.total_open_ports} open ports, "
            f"{self.total_vulnerabilities} vulnerabilities, "
            f"{self.duration_seconds:.1f}s"
        )
