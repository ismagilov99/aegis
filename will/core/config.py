"""Configuration - modes, TOML config file, auto-detection"""

import os
import tomllib
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, List, Dict, Any

DEFAULT_CONFIG_PATH = os.path.expanduser("~/.will/config.toml")


def is_android() -> bool:
    if "TERMUX_VERSION" in os.environ or "ANDROID_ROOT" in os.environ:
        return True
    if "com.termux" in os.path.expanduser("~"):
        return True
    return os.path.exists("/system/bin/getprop")


class Mode(Enum):
    CORE = "core"
    TACTICAL = "tactical"
    STRATEGIC = "strategic"

    @property
    def display_name(self) -> str:
        return {Mode.CORE: "Core", Mode.TACTICAL: "Tactical", Mode.STRATEGIC: "Strategic"}[self]

    @property
    def description(self) -> str:
        return {
            Mode.CORE: "Basic scanning (no root required)",
            Mode.TACTICAL: "Advanced Wi-Fi (requires adapter)",
            Mode.STRATEGIC: "Full control (PC only)",
        }[self]

    @property
    def available_features(self) -> List[str]:
        return {
            Mode.CORE: ["ping_sweep", "tcp_scan", "banner_grab", "os_detection",
                       "cve_check", "system_monitor", "html_report", "json_report"],
            Mode.TACTICAL: ["ping_sweep", "tcp_scan", "udp_scan", "syn_scan", "banner_grab",
                            "os_detection", "cve_check", "system_monitor", "html_report",
                            "json_report", "packet_capture", "arp_spoof_detect",
                            "wifi_wardriving", "hidden_ssid"],
            Mode.STRATEGIC: ["ping_sweep", "tcp_scan", "udp_scan", "syn_scan", "banner_grab",
                             "os_detection", "cve_check", "system_monitor", "html_report",
                             "json_report", "sarif_report", "packet_capture", "arp_spoof_detect",
                             "wifi_wardriving", "hidden_ssid", "network_mapping",
                             "ai_analysis", "plugins"],
        }[self]


@dataclass
class Config:
    mode: Mode = Mode.CORE
    theme: str = "hacker"
    verbose: bool = False
    log_file: Optional[str] = None
    scanner_timeout: float = 3.0
    scanner_workers: int = 10
    scanner_async: bool = True
    default_targets: Optional[str] = None
    monitor_refresh_interval: int = 10
    monitor_eco_interval: int = 20
    monitor_eco_threshold: int = 50
    report_output_dir: str = field(default_factory=lambda: os.path.expanduser("~/storage/shared/AEGIS_Reports"))
    report_format: str = "html"
    wifi_interface: Optional[str] = None
    wifi_monitor_mode: bool = False
    ai_enabled: bool = False
    ai_model: str = "local"
    plugins_enabled: bool = False
    plugins_dir: str = field(default_factory=lambda: os.path.expanduser("~/.will/plugins"))

    def __post_init__(self):
        if self.mode == Mode.STRATEGIC and is_android():
            self.mode = Mode.TACTICAL if self.wifi_monitor_mode else Mode.CORE

    def has_feature(self, feature: str) -> bool:
        return feature in self.mode.available_features

    def get_features(self) -> List[str]:
        return self.mode.available_features


def detect_mode() -> Mode:
    if is_android():
        return Mode.TACTICAL if _check_wifi_monitor_mode() else Mode.CORE
    return Mode.STRATEGIC


def _check_wifi_monitor_mode() -> bool:
    return False


def _apply(config: Config, data: Dict[str, Any]) -> None:
    g = data.get("general", {})
    s = data.get("scanner", {})
    m = data.get("monitor", {})
    r = data.get("report", {})
    if "mode" in g:
        config.mode = Mode(g["mode"])
    config.theme = g.get("theme", config.theme)
    config.verbose = g.get("verbose", config.verbose)
    config.scanner_timeout = float(s.get("timeout", config.scanner_timeout))
    config.scanner_workers = int(s.get("workers", config.scanner_workers))
    config.monitor_refresh_interval = int(m.get("refresh_interval", config.monitor_refresh_interval))
    config.monitor_eco_interval = int(m.get("eco_interval", config.monitor_eco_interval))
    config.monitor_eco_threshold = int(m.get("eco_threshold", config.monitor_eco_threshold))
    config.report_output_dir = os.path.expanduser(r.get("output_dir", config.report_output_dir))
    config.report_format = r.get("format", config.report_format)


def get_config(mode: Optional[str] = None, config_file: Optional[str] = None) -> Config:
    config = Config()
    path = config_file or DEFAULT_CONFIG_PATH
    loaded_mode = False
    if os.path.exists(path):
        try:
            with open(path, "rb") as f:
                data = tomllib.load(f)
            _apply(config, data)
            loaded_mode = "mode" in data.get("general", {})
        except (OSError, tomllib.TOMLDecodeError, ValueError):
            pass
    if mode:
        try:
            config.mode = Mode(mode.lower())
        except ValueError as e:
            raise ValueError(f"Invalid mode: {mode}. Must be one of: core, tactical, strategic") from e
    elif not loaded_mode:
        config.mode = detect_mode()
    config.__post_init__()
    return config


def save_default_config(path: str = DEFAULT_CONFIG_PATH) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    content = (
        '[general]\nmode = "core"\ntheme = "hacker"\nverbose = false\n\n'
        '[scanner]\ntimeout = 3.0\nworkers = 20\n\n'
        '[monitor]\nrefresh_interval = 10\neco_interval = 20\neco_threshold = 50\n\n'
        '[report]\noutput_dir = "~/storage/shared/AEGIS_Reports"\nformat = "html"\n'
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path
