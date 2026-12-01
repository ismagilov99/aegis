"""
Host model - represents a discovered network device
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List

from .port import Port
from .vulnerability import Vulnerability
from .banner import Banner


class HostStatus(Enum):
    """Status of a host in the network"""
    UNKNOWN = "unknown"
    ALIVE = "alive"
    UNREACHABLE = "unreachable"
    FILTERED = "filtered"
    ERROR = "error"


@dataclass
class Host:
    """Represents a discovered network host"""
    
    # Required fields
    ip: str
    
    # Network identity
    mac: Optional[str] = None
    vendor: Optional[str] = None
    hostname: Optional[str] = None
    
    # OS detection
    os_guess: Optional[str] = None
    os_confidence: int = 0  # 0-100
    ttl: Optional[int] = None
    
    # Scan results
    open_ports: List[Port] = field(default_factory=list)
    banners: List[Banner] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    
    # Metadata
    status: HostStatus = HostStatus.UNKNOWN
    risk_score: int = 100  # 0-100, higher is safer
    risk_level: str = "Low"  # Low, Medium, High, Critical
    
    # Geographic info (if available)
    geo_location: Optional[str] = None
    reputation_score: Optional[int] = None  # AbuseIPDB score
    
    # Timing
    scan_duration_ms: int = 0
    
    def calculate_risk(self) -> None:
        """Calculate risk score based on vulnerabilities"""
        severity_weights = {
            "Critical": 25,
            "High": 15,
            "Medium": 8,
            "Low": 3,
            "Info": 1,
        }
        
        penalty = 0
        for vuln in self.vulnerabilities:
            penalty += severity_weights.get(vuln.severity, 0)
        
        self.risk_score = max(0, 100 - penalty)
        
        if self.risk_score < 40:
            self.risk_level = "Critical"
        elif self.risk_score < 60:
            self.risk_level = "High"
        elif self.risk_score < 80:
            self.risk_level = "Medium"
        else:
            self.risk_level = "Low"
    
    def add_port(self, port: Port) -> None:
        """Add a port to the host"""
        self.open_ports.append(port)
    
    def add_vulnerability(self, vuln: Vulnerability) -> None:
        """Add a vulnerability and recalculate risk"""
        self.vulnerabilities.append(vuln)
        self.calculate_risk()
    
    def to_dict(self) -> dict:
        """Convert host to dictionary for JSON serialization"""
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "hostname": self.hostname,
            "os_guess": self.os_guess,
            "os_confidence": self.os_confidence,
            "ttl": self.ttl,
            "open_ports": [p.to_dict() for p in self.open_ports],
            "banners": [b.to_dict() for b in self.banners],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "status": self.status.value,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "geo_location": self.geo_location,
            "reputation_score": self.reputation_score,
            "scan_duration_ms": self.scan_duration_ms,
        }
