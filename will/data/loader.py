"""Data loader - loads CVE database and other external data"""

import json
import os
from typing import Dict, List, Any
from will.core.logging import get_logger

logger = get_logger(__name__)

_DATA_DIR = os.path.dirname(os.path.abspath(__file__))


def get_data_path(filename: str) -> str:
    """Get full path to a data file"""
    return os.path.join(_DATA_DIR, filename)


def load_cve_db() -> Dict[str, Any]:
    """Load CVE database from JSON file
    
    Returns:
        Dict with 'signatures' and 'port_hints' keys
    """
    path = get_data_path("cve_db.json")
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        logger.debug(f"Loaded CVE database: {data.get('version', 'unknown')} "
                     f"({len(data.get('signatures', []))} signatures, "
                     f"{len(data.get('port_hints', {}))} port hints)")
        return data
    except (OSError, json.JSONDecodeError) as e:
        logger.error(f"Failed to load CVE database from {path}: {e}")
        return {"version": "unknown", "signatures": [], "port_hints": {}}


def get_signatures() -> List[Dict[str, str]]:
    """Get CVE signatures from database"""
    return load_cve_db().get("signatures", [])


def get_port_hints() -> Dict[str, Dict[str, str]]:
    """Get port hints from database"""
    return load_cve_db().get("port_hints", {})
