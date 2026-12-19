from __future__ import annotations

from pathlib import Path

import pytest

from anomaly_watcher.config import (
    DEFAULT_CONFIG,
    apply_env_overrides,
    get_env_config,
    load_config,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_missing_config_returns_defaults(tmp_path: Path) -> None:
    config = load_config(tmp_path / "missing.toml")
    assert config == DEFAULT_CONFIG
    config["general"]["interface"] = "changed"
    assert DEFAULT_CONFIG["general"]["interface"] == "any"


def test_default_toml_matches_builtin_defaults() -> None:
    config = load_config(REPO_ROOT / "config" / "default.toml")
    assert config == DEFAULT_CONFIG


def test_load_config_deep_merges_partial_sections(tmp_path: Path) -> None:
    path = tmp_path / "custom.toml"
    path.write_text(
        '[general]\ninterface = "eth0"\nretention_days = 7\n\n[storage]\npath = "x.db"\n',
        encoding="utf-8",
    )
    config = load_config(path)

    assert config["general"]["interface"] == "eth0"
    assert config["general"]["retention_days"] == 7
    assert config["general"]["timeout"] == 30
    assert config["general"]["baseline_window"] == 300
    assert config["monitor"] == DEFAULT_CONFIG["monitor"]
    assert config["storage"]["path"] == "x.db"


def test_load_config_rejects_invalid_toml(tmp_path: Path) -> None:
    path = tmp_path / "broken.toml"
    path.write_text("[general\ninterface = ", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid TOML"):
        load_config(path)


def test_get_env_config_filters_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AW_GENERAL_INTERFACE", "eth9")
    monkeypatch.setenv("AW_FOO", "bar")
    monkeypatch.setenv("OTHER_FOO", "ignored")
    flat = get_env_config()
    assert flat["general_interface"] == "eth9"
    assert flat["foo"] == "bar"
    assert "other_foo" not in flat

    custom = get_env_config(prefix="XW_")
    assert flat["general_interface"] == "eth9"
    assert custom == {}


def test_apply_env_overrides_coerces_types(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AW_GENERAL_INTERFACE", "eth1")
    monkeypatch.setenv("AW_GENERAL_PROMISCUOUS", "true")
    monkeypatch.setenv("AW_GENERAL_TIMEOUT", "15")
    monkeypatch.setenv("AW_MONITOR_DNS_THRESHOLD", "25")
    monkeypatch.setenv("AW_STORAGE_PATH", "tmp/custom.db")
    monkeypatch.setenv("AW_NOT_A_REAL_OPTION", "ignored")

    base = load_config(REPO_ROOT / "config" / "default.toml")
    overridden = apply_env_overrides(base)

    assert overridden["general"]["interface"] == "eth1"
    assert overridden["general"]["promiscuous"] is True
    assert overridden["general"]["timeout"] == 15
    assert overridden["monitor"]["dns_threshold"] == 25
    assert overridden["storage"]["path"] == "tmp/custom.db"
    assert overridden["general"]["retention_days"] == 30
    assert base["general"]["interface"] == "any"


def test_apply_env_overrides_shorthand_and_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AW_INTERFACE", "wlan0")
    monkeypatch.setenv("AW_PROMISCUOUS", "off")
    overridden = apply_env_overrides(load_config(REPO_ROOT / "config" / "default.toml"))
    assert overridden["general"]["interface"] == "wlan0"
    assert overridden["general"]["promiscuous"] is False


def test_apply_env_overrides_rejects_bad_values(monkeypatch: pytest.MonkeyPatch) -> None:
    base = load_config(REPO_ROOT / "config" / "default.toml")

    monkeypatch.setenv("AW_GENERAL_PROMISCUOUS", "maybe")
    with pytest.raises(ValueError, match="boolean"):
        apply_env_overrides(base)

    monkeypatch.delenv("AW_GENERAL_PROMISCUOUS")
    monkeypatch.setenv("AW_MONITOR_DNS_THRESHOLD", "many")
    with pytest.raises(ValueError):
        apply_env_overrides(base)
