"""Anomaly-Watcher: rule-based network anomaly detection."""

from __future__ import annotations

import logging as _logging

# Scapy's loader logs a noisy warning when libpcap is absent (common on Windows
# without Npcap). LiveCapture reports fallback details itself, so keep the
# loader quiet before Scapy is imported by any submodule.
_logging.getLogger("scapy.loading").setLevel(_logging.ERROR)

__version__ = "1.0.0"

__all__ = ["__version__"]
