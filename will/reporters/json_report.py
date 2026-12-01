"""JSON report exporter with atomic write"""

import json
import os
import tempfile
from will.core.logging import get_logger
from will.models.scan_result import ScanResult

logger = get_logger(__name__)


class JsonReporter:
    """Exports ScanResult to JSON"""

    def export(self, result: ScanResult, path: str) -> str:
        data = result.to_dict()
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        logger.info(f"[+] JSON report saved: {path}")
        return path
