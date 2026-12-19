"""TOML configuration loading with defaults and environment overrides."""

from __future__ import annotations

import copy
import os
import tomllib
from pathlib import Path
from typing import Any

Config = dict[str, Any]

DEFAULT_CONFIG: Config = {
    "general": {
        "interface": "any",
        "promiscuous": False,
        "timeout": 30,
        "baseline_window": 300,
        "retention_days": 30,
    },
    "monitor": {
        "dns_threshold": 50,
        "port_scan_threshold": 100,
        "jitter_threshold": 50,
    },
    "storage": {"path": "data/anomaly_watcher.db"},
}

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


def _deep_merge(base: Config, override: dict[str, Any]) -> Config:
    """Recursively merge ``override`` into a copy of ``base``."""
    result: Config = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(path: str | Path = "config/default.toml") -> Config:
    """Load a TOML config file merged over built-in defaults.

    A missing file is not an error: the built-in defaults are returned so the
    tool works from any directory. Malformed TOML raises ``ValueError`` with
    the offending path.
    """
    result = copy.deepcopy(DEFAULT_CONFIG)
    config_path = Path(path)
    if not config_path.exists():
        return result

    try:
        with config_path.open("rb") as handle:
            user_config = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML in {config_path}: {exc}") from exc

    return _deep_merge(result, user_config)


def get_env_config(prefix: str = "AW_") -> dict[str, str]:
    """Return environment variables starting with ``prefix`` as lower-case keys."""
    result: dict[str, str] = {}
    for key, value in os.environ.items():
        if key.startswith(prefix):
            key_name = key[len(prefix) :].lower()
            if key_name:
                result[key_name] = value
    return result


def _coerce(value: str, template: Any) -> Any:
    """Coerce an environment string to the type of the default value."""
    if isinstance(template, bool):
        lowered = value.strip().lower()
        if lowered in _TRUE_VALUES:
            return True
        if lowered in _FALSE_VALUES:
            return False
        raise ValueError(f"Expected a boolean value, got {value!r}")
    if isinstance(template, int):
        return int(value)
    if isinstance(template, float):
        return float(value)
    return value


def apply_env_overrides(config: Config, prefix: str = "AW_") -> Config:
    """Apply ``AW_<SECTION>_<OPTION>`` environment overrides to a config copy.

    Examples: ``AW_GENERAL_INTERFACE=eth0``, ``AW_MONITOR_DNS_THRESHOLD=25`` and
    ``AW_STORAGE_PATH=/var/lib/awatcher/watch.db``. Unrecognised variables are
    ignored so unrelated shell environment settings never leak into config.
    """
    result = copy.deepcopy(config)
    flat = get_env_config(prefix)
    sections = [name for name, value in result.items() if isinstance(value, dict)]
    sections.sort(key=len, reverse=True)

    for flat_key, raw_value in flat.items():
        applied = False
        for section in sections:
            marker = f"{section}_"
            if not flat_key.startswith(marker):
                continue
            option = flat_key[len(marker) :]
            section_values = result[section]
            if option in section_values:
                section_values[option] = _coerce(raw_value, section_values[option])
                applied = True
                break
        if applied:
            continue
        # Allow shorthand names such as AW_INTERFACE when the option is unique.
        matching_sections = [s for s in sections if flat_key in result[s]]
        if len(matching_sections) == 1:
            section = matching_sections[0]
            result[section][flat_key] = _coerce(raw_value, result[section][flat_key])

    return result
