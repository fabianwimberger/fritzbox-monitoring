# FritzBox Cable Monitoring

[![CI](https://github.com/fabianwimberger/fritzbox-monitoring/actions/workflows/ci.yml/badge.svg)](https://github.com/fabianwimberger/fritzbox-monitoring/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/fabianwimberger/fritzbox-monitoring/branch/main/graph/badge.svg)](https://codecov.io/gh/fabianwimberger/fritzbox-monitoring)
[![Docker](https://github.com/fabianwimberger/fritzbox-monitoring/actions/workflows/docker-publish.yml/badge.svg)](https://github.com/fabianwimberger/fritzbox-monitoring/pkgs/container/fritzbox-monitoring)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Prometheus exporter and Grafana dashboard that keep a history of signal quality, speeds and latency for owners of a FRITZ!Box cable modem.

**[Metrics](docs/metrics.md)** · [Releases](https://github.com/fabianwimberger/fritzbox-monitoring/releases)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/demo-dark.gif">
  <img src="assets/demo-light.gif" width="100%" alt="Terminal starting the exporter with Docker Compose and reading its metrics, then the Grafana dashboard being scrolled and zoomed to a disturbance on the line">
</picture>

Demo line with generated readings.

## Background

AVM's web UI shows live DOCSIS values but keeps no history, which makes intermittent cable problems hard to track down. The FritzBox exposes the same data through its internal endpoints. This exporter reads them and serves them as Prometheus metrics.

## Features

- **DOCSIS signal** — upstream and downstream power levels, SNR, modulation (QAM), frequencies, latency
- **Error tracking** — corrected and uncorrected downstream errors, including those during an exporter restart
- **Connection speeds** — current upload and download speed and maximum link rates via TR-064
- **Ping monitoring** — round-trip time to a target you choose
- **LAN hosts** — which devices the FritzBox reports as active
- **Grafana dashboard** — ready to import
- **Docker image** — Alpine-based, for AMD64 and ARM64

## Quick Start

### Requirements

- AVM FritzBox with a DOCSIS cable connection
- Docker with Docker Compose, or Python 3.13+
- Prometheus and Grafana

### 1. Create a FritzBox User

In the FritzBox web interface, under **System > FRITZ!Box Users**, use a user that is allowed to view cable information. It does not have to be an administrator.

### 2. Start the Exporter

```bash
git clone https://github.com/fabianwimberger/fritzbox-monitoring.git
cd fritzbox-monitoring
cp .env.example .env   # set FRITZBOX_USER and FRITZBOX_PASSWORD
docker compose up -d
curl -s http://localhost:8000/metrics | grep fritzbox_up
```

`fritzbox_up 1.0` means the DOCSIS data was read. If it shows `0.0`, run the last command again, then see [Troubleshooting](#troubleshooting).

> [!WARNING]
> The metrics page has no login and includes the names, IP and MAC addresses of your LAN devices. Keep port 8000 on your own network.

<details>
<summary>Build the image from source</summary>

```bash
cp docker-compose.override.yml.example docker-compose.override.yml
make build
make up
```

</details>

<details>
<summary>Run without Docker</summary>

Export the variables first; `.env` is not loaded. Point `STATE_FILE` at a writable path.

```bash
uv sync
export FRITZBOX_USER=your-fritzbox-username
read -rsp 'FritzBox password: ' FRITZBOX_PASSWORD && export FRITZBOX_PASSWORD
export STATE_FILE="$PWD/state.json"
.venv/bin/python exporter.py
```

</details>

### 3. Add the Prometheus Job

Add this to `prometheus.yml` and reload Prometheus. If Prometheus runs in a container or on another machine, replace `localhost` with the address of the exporter's host.

```yaml
scrape_configs:
  - job_name: 'fritzbox'
    static_configs:
      - targets: ['localhost:8000']
    scrape_interval: 30s
```

### 4. Import the Dashboard

In Grafana, open **Dashboards > New > Import** and upload `grafana-dashboard.json`. Then pick your Prometheus data source at the top of the dashboard. Graphs fill in after a few scrapes.

## How It Works

```mermaid
flowchart LR
  FB([FritzBox]):::ext --> EX
  PT([Ping target]):::ext <--> EX
  EX[Exporter<br/>:8000/metrics] -->|scrape| P[(Prometheus)]:::store
  P --> G([Grafana]):::out
  classDef default fill:#868d8614,stroke:#868d86
  classDef ext stroke:#868d86,stroke-dasharray:4 3
  classDef store fill:#3f8fd626,stroke:#3f8fd6
  classDef out fill:#3f8fd666,stroke:#3f8fd6
```

- Each scrape starts a read: DOCSIS channels from the web interface (`data.lua`), speeds and LAN hosts via TR-064, and 5 pings to `PING_TARGET`. The values a scrape returns come from the previous read.
- The error counters start at 0 when the exporter starts. The last FritzBox readings are saved in `STATE_FILE`, so errors during a restart are still counted.

## Metrics

All metrics start with `fritzbox_`. [docs/metrics.md](docs/metrics.md) lists them with their labels. The dashboard ([overview](assets/dashboard.png)) shows:

**Signal**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-signal-dark.webp">
  <img src="assets/dashboard-signal-light.webp" width="100%" alt="Downstream and upstream power levels, downstream SNR and latency per channel over six hours">
</picture>

**Speed and ping**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-speed-dark.webp">
  <img src="assets/dashboard-speed-light.webp" width="100%" alt="Connection speed graph with maximum link rates, and ping latency graph">
</picture>

**Errors.** A panel with no data means no errors have been counted since the exporter started.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-errors-dark.webp">
  <img src="assets/dashboard-errors-light.webp" width="100%" alt="Corrected and uncorrected errors per minute with a burst on several channels">
</picture>

**Modulation**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/dashboard-modulation-dark.webp">
  <img src="assets/dashboard-modulation-light.webp" width="100%" alt="Downstream and upstream QAM per channel, with short drops to a lower order">
</picture>

## Configuration

Set these as environment variables, with Docker Compose in `.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `FRITZBOX_IP` | factory address of a FritzBox | IP address of your FritzBox, if you changed it |
| `FRITZBOX_USER` | *(required)* | FritzBox username |
| `FRITZBOX_PASSWORD` | *(required)* | FritzBox password |
| `PING_TARGET` | `1.1.1.1` | Host to ping for latency |
| `PORT` | `8000` | Exporter HTTP port; with Compose, change the `ports` mapping too |
| `STATE_FILE` | `/app/data/fritzbox_exporter_state.json` | File with the last error counter readings |
| `LAN_HOST_INTERVAL_SECONDS` | `180` | Minimum time between LAN host refreshes |
| `TR064_CONNECTION_MAX_AGE_SECONDS` | `600` | How long a TR-064 connection is reused |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Authentication failed` in the log | The user must exist under **System > FRITZ!Box Users** and be allowed to view cable information |
| No DOCSIS metrics | Only cable models expose them; DSL and fiber models do not |
| Ping metrics missing outside Docker | `ping` must be installed on the host; the image ships `iputils` |

Logs: `docker compose logs -f`

Independent project, not affiliated with AVM GmbH. "AVM" and "FRITZ!Box" are trademarks of AVM GmbH. Use at your own risk.

## License

[MIT](LICENSE).

### Third-Party Licenses

| Component | License |
|---|---|
| [prometheus_client](https://github.com/prometheus/client_python) | Apache-2.0 AND BSD-2-Clause |
| [requests](https://github.com/psf/requests) | Apache-2.0 |
| [fritzconnection](https://github.com/kbr/fritzconnection) | MIT |
| [pingparsing](https://github.com/thombashi/pingparsing) | MIT |
