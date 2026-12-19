# Anomaly-Watcher

**Production-ready, rule-based network anomaly detection** with a pitch-black Rich TUI, Scapy packet capture, latency baselining, and SQLite storage. Everything runs locally in Python: no LLMs, no ML models, and no external paid APIs.

```text
                        Anomaly-Watcher Live Dashboard
+-----------------------------------------------------------------------------+
| Metric       | Value          | Details                                     |
|--------------+----------------+---------------------------------------------|
| Packets/sec  | 20.0           | 390 captured | uptime 00:00:20              |
| Anomalies    | 5              | see latest alerts                           |
| Avg RTT (ms) | 18.7           | TCP handshake / latency baseline            |
| Jitter (ms)  | 0.6            | rolling inter-sample deviation              |
| Baseline Z   | 0.95           | MAD robust score (|z| > 3.5 flags a spike)  |
| Source       | mock / any     | data/anomaly_watcher.db                     |
| Latest alert | new egress     | Connection to unknown external IP 8.8.4.4   |
+-----------------------------------------------------------------------------+
```

## Features

- **Pitch-black live dashboard** — `#000000` background with cyan, amber, and red accents. Shows packets/sec, anomaly count, average RTT, jitter, robust baseline z-score, source mode, uptime, and the latest alert.
- **Real packet capture with graceful fallback** — Scapy `AsyncSniffer` for live capture (Windows Npcap / Linux libpcap). When Npcap/libpcap or raw-socket privileges are unavailable, Anomaly-Watcher automatically switches to synthetic mock traffic and tells you why.
- **Deterministic mock traffic** — `--mock` generates repeatable DNS, HTTPS, ICMP, and ARP traffic plus scripted scenarios that exercise every detector (a 20-second run typically records all five anomaly types).
- **Pcap replay** — `--replay capture.pcap` feeds a capture back through the same detection pipeline, optionally looping.
- **Five rule-based detectors**:
  - DNS burst per source IP in a sliding 60-second window.
  - TCP SYN port scan (unique destination ports per source) in a sliding 60-second window.
  - ARP spoofing (one IP claimed by multiple MACs in ARP replies).
  - New external egress after a short learning warm-up.
  - Jitter spikes using a robust MAD z-score.
- **Latency measurement** — Scapy TCP SYN → SYN-ACK RTT tracker and an async ICMP echo jitter probe, scored against a rolling median/MAD baseline.
- **SQLite storage** — WAL mode, indexed queries, batched packet inserts, baseline snapshots, configurable retention pruning, and atomic JSON/CSV export.
- **Cross-platform** — Windows 11 and Linux (Kali/Debian); mock mode works everywhere with no special privileges.
- **Quality gates** — pytest, ruff (lint + format), and mypy, all wired into GitHub Actions.

## Quick Start

Requires Python 3.11 or newer.

```bash
# 1. Create an isolated environment and install (editable, with dev tools)
uv venv
source .venv/bin/activate            # Linux/macOS
# .venv\Scripts\Activate.ps1         # Windows PowerShell
uv pip install -e ".[dev]"

# 2. Live dashboard on a real interface
awatcher monitor --interface eth0

# 3. Try it with no privileges using deterministic mock traffic
awatcher monitor --mock --duration 20

# 4. Export stored anomalies as JSON (non-interactive)
awatcher summary --output anomalies.json

# 5. Run the test suite
pytest tests/ -v
```

Without activating the environment, the CLI can also be launched with `python -m anomaly_watcher.cli ...` or `python -m anomaly_watcher ...` after installation.

## CLI Reference

### `awatcher monitor`

Captures packets, runs the rules and latency probes, stores results in SQLite, and shows the Rich dashboard (or one final snapshot with `--no-tui`).

| Option | Description |
| --- | --- |
| `-i, --interface TEXT` | Interface to capture on. Default: `general.interface` from config (`any`). On Windows, `any` lets Scapy choose the default route interface. |
| `-t, --timeout FLOAT` | Read timeout in seconds (how long to wait for the next packet). Default: `general.timeout` (`30`). |
| `-c, --config PATH` | TOML config file. Default: `config/default.toml`; missing files fall back to built-in defaults. |
| `--db TEXT` | SQLite path; overrides `storage.path`. |
| `--duration FLOAT` | Stop after N seconds. Omit to run until `Ctrl+C`. |
| `--mock` | Use synthetic traffic (cannot be combined with `--replay`). |
| `--replay PATH` | Replay a `.pcap`/`.pcapng` file in a loop at 50 packets/sec. |
| `--no-tui` | Disable the live dashboard and print one final snapshot. Useful in CI and redirected output. |
| `--promiscuous / --no-promiscuous` | Override `general.promiscuous` for live capture. |

Examples:

```bash
# Synthetic demo that exercises all detectors, then exits
awatcher monitor --mock --duration 20 --no-tui

# Capture live as root (Linux), writing to a custom database
sudo awatcher monitor --interface eth0 --db /var/lib/awatcher/watch.db

# Replay a pcap in a loop
awatcher monitor --replay samples/capture.pcap --duration 30

# Use a custom config with a shorter DNS threshold
awatcher monitor --mock --duration 10 --config config/demo.toml
```

### `awatcher summary`

Non-interactive JSON export of all stored anomalies. This is the script-friendly mode for cron jobs and pipelines.

| Option | Description |
| --- | --- |
| `-o, --output PATH` | Output JSON file. Default: `anomalies_summary.json`. Parent directories are created. |
| `--db TEXT` | SQLite path; overrides `storage.path`. |
| `-c, --config PATH` | TOML config file. |

```bash
awatcher summary --output reports/anomalies.json
```

The exported JSON is an array of objects with `id`, `timestamp`, `type`, `detail`, `source_ip`, and `dest_ip`.

## Detectors

| Rule | Trigger | Config key | What is stored / shown |
| --- | --- | --- | --- |
| DNS burst | A single source IP sends at least `dns_threshold` DNS queries (`qr == 0`) within 60 s. | `monitor.dns_threshold` (default `50`) | Source IP, query count, window, description. Responses and per-source traffic are separated. |
| Port scan | A single source IP sends pure TCP `SYN` packets to at least `port_scan_threshold` unique destination ports within 60 s. | `monitor.port_scan_threshold` (default `100`) | Source IP, unique-port count at trigger, sample ports. SYN-ACK/ACK/RST packets are ignored. |
| ARP spoofing | ARP replies map the same sender IP to two different sender MACs. | Built-in | Duplicate IP and conflicting MAC pair. Repeated conflicts are reported once per batch. |
| New egress | A packet is sent to an external IP outside the learned known set, after a 2-second warm-up. | Built-in | Source and destination IP. Private, loopback, link-local, multicast, reserved, and broadcast destinations are treated as internal. |
| Jitter spike | An RTT sample has robust z-score `|z| > 3.5` **and** deviates from the baseline median by at least `jitter_threshold` ms, after 8 warm-up samples. | `monitor.jitter_threshold` (default `50` ms) | RTT in ms, robust z-score, baseline median, description. |

Notes:

- Alerts for the packet rules are de-duplicated per source/target with a 30-second cooldown so a single incident does not flood the database. Jitter spikes are recorded individually.
- Streaming detection keeps a 65-second packet buffer and evaluates the rules per batch. Mock mode delivers 20 packets/sec in 5-packet batches.
- During warm-up, destinations seen in normal traffic are learned so routine DNS/HTTPS traffic does not raise new-egress alerts. In mock mode, `8.8.4.4` is the first external destination outside the baseline.
- The robust z-score uses `(value - median) / (1.4826 * MAD)`. When MAD is zero (a perfectly flat baseline), `z_score` returns `None`, while `is_anomaly` still flags any meaningful deviation.

## Configuration

Default configuration lives in [`config/default.toml`](config/default.toml):

```toml
[general]
interface = "any"
promiscuous = false
timeout = 30
baseline_window = 300
retention_days = 30

[monitor]
dns_threshold = 50
port_scan_threshold = 100
jitter_threshold = 50

[storage]
path = "data/anomaly_watcher.db"
```

- Partial config files are deep-merged over built-in defaults.
- `general.timeout` is the per-read packet timeout used by live capture.
- `general.baseline_window` is the number of rolling latency samples kept.
- `general.retention_days` controls pruning of packets and anomalies on shutdown.
- `monitor.jitter_threshold` is the minimum absolute RTT deviation in milliseconds required for a jitter alert.

### Environment overrides

Every option can be overridden with `AW_<SECTION>_<OPTION>` (case-insensitive), coerced to the type of the default value:

```bash
export AW_GENERAL_INTERFACE=eth0
export AW_GENERAL_PROMISCUOUS=true
export AW_MONITOR_DNS_THRESHOLD=25
export AW_STORAGE_PATH=/var/lib/awatcher/watch.db
```

Shorthand names such as `AW_INTERFACE=eth0` also work when the option name is unique. Unknown variables are ignored. Booleans accept `true/false`, `1/0`, `yes/no`, and `on/off`.

## OS Notes

### Windows 11

- Live capture needs [Npcap](https://npcap.com/) (installed with "WinPcap API-compatible Mode"). Run the terminal as Administrator if you need promiscuous capture or raw-socket probes.
- With the default interface `any`, Scapy selects its default route interface. To capture a specific adapter, pass its name, for example `--interface "Wi-Fi"`.
- If Npcap is missing, the interface is unknown, or permissions are insufficient, `LiveCapture` switches to synthetic mock traffic automatically. The dashboard shows `Source: mock` and the CLI prints the fallback reason.
- Without an elevated shell, TCP SYN and ICMP probes may be unavailable; latency metrics show `—` while packet detection still works.

### Linux (Kali / Debian)

- Live capture uses `libpcap`; install it if needed (`sudo apt install libpcap0.8`).
- Run with `sudo awatcher monitor -i eth0` (or grant `CAP_NET_RAW`/`CAP_NET_ADMIN` to the Python interpreter). Unprivileged runs automatically fall back to mock traffic rather than crashing.
- Use `ip link` to list interface names. `any` captures on all interfaces via libpcap.

## Repository Layout

```text
Anomaly-Watcher/
├── .github/workflows/ci.yml
├── .gitignore
├── LICENSE
├── README.md
├── pyproject.toml
├── config/
│   └── default.toml
├── src/anomaly_watcher/
│   ├── __init__.py
│   ├── __main__.py        # python -m anomaly_watcher entry point
│   ├── cli.py             # Typer commands, async capture/detection loop, latency worker
│   ├── config.py          # TOML loading, deep merge, AW_* env overrides
│   ├── capture.py         # PacketSource protocol, LiveCapture, MockSource, ReplaySource
│   ├── sockets.py         # Safe psutil connection/process mapping and local IPs
│   ├── latency.py         # TCP RTT tracker, ICMP jitter probe, RollingBaseline (MAD)
│   ├── detectors.py       # Stateless rule-based detectors
│   ├── storage.py         # SQLite WAL schema, pruning, JSON/CSV export
│   └── tui.py             # Pitch-black Rich dashboard + JSON summary helper
└── tests/
    ├── conftest.py
    ├── test_capture.py
    ├── test_cli_smoke.py
    ├── test_config.py
    ├── test_detectors.py
    ├── test_latency.py
    ├── test_sockets.py
    ├── test_storage.py
    └── test_tui.py
```

### Data flow

1. A `PacketSource` (`LiveCapture`, `MockSource`, or `ReplaySource`) yields Scapy packets.
2. The monitor loop stores packet metadata in SQLite (batched commits), feeds a 65-second ring buffer, updates learned destinations, and runs the stateless detectors.
3. An independent latency worker samples TCP RTT (synthetic in mock mode, optional ICMP jitter in live mode), scores samples against the rolling baseline, and records jitter spikes/baselines.
4. New alerts are persisted immediately, de-duplicated, and surfaced to `DashboardState`.
5. The TUI task renders the shared state four times per second; `awatcher summary` can export the database at any time. On shutdown, packet rows are committed and retention pruning runs.

## Python API

The detectors and storage layer are usable independently of the CLI:

```python
from anomaly_watcher.detectors import detect_dns_burst, detect_port_scan
from anomaly_watcher.storage import AnomalyDB

with AnomalyDB("data/anomaly_watcher.db") as db:
    anomalies = db.get_anomalies()
    db.export_json("anomalies.json")
    db.export_csv("anomalies.csv", table="anomalies")
    db.export_csv("packets.csv", table="packets")
    db.prune_packets(older_than_days=30)
    db.upsert_baseline("latency_rtt_ms", median=18.4, mad=1.1)
```

SQLite tables:

- `packets` — timestamp, source/destination IP and port, protocol, flags, length.
- `anomalies` — timestamp, type, detail, source IP, destination IP.
- `baselines` — key, median, MAD, last update time.
- `metadata` — key/value store (for example `schema_version`).

## Development

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"

ruff check .
ruff format --check .
mypy src/
pytest tests/ -v --cov=anomaly_watcher --cov-report=term-missing
```

The GitHub Actions workflow in `.github/workflows/ci.yml` runs the same lint, format, type-check, and test steps on Python 3.11.

## Safety and Limitations

- Only capture traffic on networks you own or are explicitly authorized to monitor. Captured metadata stays in your local SQLite database.
- ARP spoofing detection only sees ARP traffic that reaches the capturing host (on switched LANs, typically broadcasts and traffic to/from the host).
- Rule thresholds are starting points. Tune `dns_threshold`, `port_scan_threshold`, and `jitter_threshold` for your network.
- Mock traffic is synthetic and deterministic for demos/tests; it is not a substitute for live capture. Replay timestamps come from the pcap, while detection windows use packet timestamps and buffering uses arrival time.
- Raw packet capture and probes depend on OS privileges and drivers; fallback behavior is intentional.

## License

MIT — see [LICENSE](LICENSE).
