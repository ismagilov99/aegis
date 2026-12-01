from will.core import get_config, setup_logging
from will.scanner.engine import ScanEngine
from will.scanner.discovery import HostDiscovery

setup_logging()
config = get_config()
print(f"Mode: {config.mode.display_name} ({len(config.get_features())} features)")

discovery = HostDiscovery(config)
print(f"Local network: {discovery.get_local_network()}")

engine = ScanEngine(config)
result = engine.scan(target="127.0.0.1/32", scan_type="default")
print(result.summary())
for h in result.hosts:
    ports = [p.number for p in h.open_ports]
    print(f"Host {h.ip} | OS: {h.os_guess} | ports: {ports} | findings: {len(h.vulnerabilities)} | risk: {h.risk_level}")
print("SMOKE TEST OK")
