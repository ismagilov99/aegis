"""
Service model - represents a detected network service
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class Service:
    """Represents a detected network service"""
    
    name: str
    port: int
    protocol: str = "tcp"
    
    # Details
    version: Optional[str] = None
    product: Optional[str] = None
    extra_info: Optional[str] = None
    
    # Fingerprinting
    confidence: int = 100  # 0-100
    method: Optional[str] = None  # How we detected it
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            "name": self.name,
            "port": self.port,
            "protocol": self.protocol,
            "version": self.version,
            "product": self.product,
            "extra_info": self.extra_info,
            "confidence": self.confidence,
            "method": self.method,
        }
    
    def __str__(self) -> str:
        parts = [self.name]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        return " ".join(parts)
