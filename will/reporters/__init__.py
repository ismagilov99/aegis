"""Report generation - JSON, HTML, SARIF"""

import os
from will.core.config import Config
from .json_report import JsonReporter
from .html_report import HtmlReporter
from .sarif import SarifReporter

__all__ = ["JsonReporter", "HtmlReporter", "SarifReporter", "ensure_output_dir"]


def ensure_output_dir(config: Config) -> str:
    preferred = config.report_output_dir
    fallback = os.path.expanduser("~/aegis_reports")
    for path in (preferred, fallback):
        try:
            os.makedirs(path, exist_ok=True)
            if os.access(path, os.W_OK):
                return path
        except OSError:
            continue
    return fallback
