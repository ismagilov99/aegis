"""
Custom exceptions for AEGIS Network Auditor
"""


class WILLException(Exception):
    """Base exception for all AEGIS errors"""
    pass


class NetworkTimeoutError(WILLException):
    """Raised when a network operation times out"""
    pass


class PermissionDeniedError(WILLException):
    """Raised when an operation requires elevated permissions"""
    pass


class ProbeFailedError(WILLException):
    """Raised when a security probe fails"""
    pass


class InvalidModeError(WILLException):
    """Raised when an invalid operating mode is specified"""
    pass


class FeatureNotAvailableError(WILLException):
    """Raised when a feature is not available in current mode"""
    pass


class ConfigurationError(WILLException):
    """Raised when configuration is invalid or missing"""
    pass


class ReportGenerationError(WILLException):
    """Raised when report generation fails"""
    pass


class ScannerError(WILLException):
    """Raised when network scanning fails"""
    pass


class MonitorError(WILLException):
    """Raised when system monitoring fails"""
    pass
