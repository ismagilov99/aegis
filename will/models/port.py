"""
Port model - represents a network port
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Protocol(Enum):
    """Network protocols"""
    TCP = "tcp"
    UDP = "udp"
    SCTP = "sctp"


class PortState(Enum):
    """Possible states of a port"""
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNFILTERED = "unfiltered"
    OPEN_FILTERED = "open|filtered"
    CLOSED_FILTERED = "closed|filtered"


@dataclass
class Port:
    """Represents a network port"""
    
    number: int
    protocol: Protocol = Protocol.TCP
    state: PortState = PortState.OPEN
    
    # Service info
    service_name: Optional[str] = None
    service_version: Optional[str] = None
    product: Optional[str] = None
    
    # Metadata
    reason: Optional[str] = None  # Why port is in this state
    response_time_ms: int = 0
    
    def __post_init__(self):
        """Validate port number"""
        if not 0 <= self.number <= 65535:
            raise ValueError(f"Invalid port number: {self.number}")
    
    def to_dict(self) -> dict:
        """Convert to dictionary"""
        return {
            "number": self.number,
            "protocol": self.protocol.value,
            "state": self.state.value,
            "service_name": self.service_name,
            "service_version": self.service_version,
            "product": self.product,
            "reason": self.reason,
            "response_time_ms": self.response_time_ms,
        }
    
    def __str__(self) -> str:
        return f"{self.number}/{self.protocol.value} ({self.state.value})"
