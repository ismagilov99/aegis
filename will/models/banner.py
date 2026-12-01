"""
Banner model - represents a captured service banner
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Banner:
    """Represents a captured service banner"""
    
    port: int
    raw: str
    protocol: str = "tcp"
    
    # Parsed info
    service: Optional[str] = None
    version: Optional[str] = None
    os_info: Optional[str] = None
    
    # Metadata
    capture_time_ms: int = 0
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            "port": self.port,
            "raw": self.raw[:500],  # Limit length
            "protocol": self.protocol,
            "service": self.service,
            "version": self.version,
            "os_info": self.os_info,
            "capture_time_ms": self.capture_time_ms,
        }
    
    def __str__(self) -> str:
        return f"Port {self.port}: {self.raw[:100]}"
