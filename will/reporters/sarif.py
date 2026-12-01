"""SARIF 2.1.0 report exporter (GitHub Security compatible)"""

import json
import os
from will.core.logging import get_logger
from will.models.scan_result import ScanResult

logger = get_logger(__name__)

LEVEL_MAP = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


class SarifReporter:
    def export(self, result: ScanResult, path: str) -> str:
        rules = {}
        results = []
        for h in result.hosts:
            for v in h.vulnerabilities:
                rule_id = v.cve_id or v.title[:60]
                if rule_id not in rules:
                    rules[rule_id] = {
                        "id": rule_id,
                        "name": "".join(c for c in v.title.title() if c.isalnum())[:60],
                        "shortDescription": {"text": v.title},
                        "fullDescription": {"text": v.description or v.title},
                        "defaultConfiguration": {"level": LEVEL_MAP.get(v.severity, "note")},
                    }
                results.append({
                    "ruleId": rule_id,
                    "level": LEVEL_MAP.get(v.severity, "note"),
                    "message": {"text": f"{v.title} on {h.ip}" + (f" ({v.cve_id})" if v.cve_id else "")},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"host://{h.ip}"},
                        }
                    }],
                    "properties": {"severity": v.severity, "host": h.ip, "confidence": v.confidence},
                })
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "AEGIS", "version": "2.0.0",
                    "informationUri": "https://github.com/ismagilov99/termux-utils",
                    "rules": list(rules.values()),
                }},
                "results": results,
                "properties": {"target": result.target, "mode": result.mode, "scanId": result.scan_id},
            }],
        }
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
        logger.info(f"[+] SARIF report saved: {path}")
        return path
