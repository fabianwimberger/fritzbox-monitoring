# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.3.4] - 2026-12-30

Channel frequencies are exported at the right scale, and a failed login is reported.

### Fixes

- Frequencies that the FRITZ!Box sends without a unit are read as MHz. They were 1000 times too low. Values already stored in Prometheus keep the old scale, so the Frequencies graph jumps once after the update.
- `fritzbox_up` goes to `0` when the login fails. Before, it kept its last value.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.3.3...v1.3.4)

## [v1.3.3] - 2026-12-21

Updates prometheus-client and the development tools.

### Dependencies

- prometheus-client 0.26.0 → 0.27.0.
- ruff 0.17.7 → 0.17.8, mypy 2.4.1 → 2.5.0.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.3.2...v1.3.3)

## [v1.3.2] - 2026-12-19

Restores DOCSIS metrics after the FRITZ!Box session expires.

### Fixes

- When the session expired, the FRITZ!Box could answer with its login page instead of an error. The exporter kept using the old session, so DOCSIS metrics stayed missing until it was restarted. It now logs in again and repeats the request.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.3.1...v1.3.2)

## [v1.3.1] - 2026-11-06

Keeps the Docker build green on dependency pull requests and updates the toolchain.

### Fixes

- The image build wrote the GitHub Actions cache on pull requests, which fails with a read-only token (`cache write denied`) and turned every Dependabot pull request red. The cache is read there and written only on pushes.

### Dependencies

- Python 3.14-alpine → 3.15-alpine in the image.
- pytest 9.1.1 → 9.2.0, mypy 2.4.0 → 2.4.1, ruff 0.17.2 → 0.17.3, types-requests 2.33.0.20261006 → 2.33.0.20261030.
- Dependencies are locked with uv.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)

## [v1.3.0] - 2026-10-10

Publishes a pre-built container image for AMD64 and ARM64.

### Features

- Publish the image to `ghcr.io/fabianwimberger/fritzbox-monitoring` for AMD64 and ARM64, tagged `latest`, `main`, the version, and the commit.
- `docker compose up -d` now pulls the published image instead of building locally.
- Add `docker-compose.override.yml.example` and a `Makefile` (`make build`, `make up`, `make clean`) for building from source.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.2.7...v1.3.0)

## [v1.2.7] - 2026-10-03

Isolates Python check dependencies and adds coverage visibility to the README.

### Fixes

- Run linting and tests in virtual environments.
- Show the Codecov coverage badge alongside the existing README badges.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.2.6...v1.2.7)

## [v1.2.6] - 2026-10-03

Centralizes Python dependency declarations and publishes test coverage.

### Dependencies

- Declare runtime and development dependencies in `pyproject.toml` for package installation and container builds.
- Pin the requests type stubs alongside the existing development dependency versions.

### Testing

- Publish coverage reports to Codecov using GitHub authentication.
- Run the full checks for pull requests to develop.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.2.5...v1.2.6)

## [v1.2.5] - 2026-10-01

Adds a container healthcheck to the Compose service.

### Features

- Check the exporter port every 30 seconds so Compose reports container health.

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
- [Full changelog](https://github.com/fabianwimberger/fritzbox-monitoring/compare/v1.2.3...v1.2.5)

## [v1.2.3] - 2026-07-31

Fixes a stuck download/upload speed reading and refreshes core dependencies.

### Fixes

- Upload/download speed metrics could freeze at a stale value after the exporter ran for a while; the underlying FritzBox TR-064 connection now rotates periodically to prevent this.

### Dependencies

- prometheus-client 0.25.0 → 0.26.0
- requests 2.33.1 → 2.34.2

### Documentation & Links

- Source: GitHub release archive.

## [v1.2.2] - 2026-05-09

Restores LAN host metadata labels so WiFi dashboards can map MAC addresses to host names and IP addresses again.

### Fixes

- Restored `name`, `ip`, and `interface` labels on `fritzbox_lan_host`.
- Updated metric documentation for the restored labels.

### Documentation & Links

- Source: GitHub release archive.

## [v1.2.1] - 2026-05-09

FritzBox Monitoring now handles scrape concurrency, counter resets, and LAN host metrics more predictably.

### Fixes

- Prevent overlapping scrapes from mutating shared exporter state at the same time
- Count DOCSIS error increments that happen across modem-side counter resets
- Remove stale DOCSIS channel state when downstream channels disappear or change
- Expose `fritzbox_up` and `fritzbox_scrape_duration_seconds` for exporter health and timing
- Store LAN host active state as the metric value instead of a changing label
- Parse decimal frequency values with Hz, kHz, MHz, and GHz units
- Default persisted state to the Docker data volume and make the exporter port configurable

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)

## [v1.2.0] - 2026-05-09

Error isolation and more reliable authentication for FRITZ!Box monitoring.

### Fixes
- Channel-level error isolation — one malformed DOCSIS channel no longer kills collection
- Parse login_sid.lua with XML parser instead of fragile string splitting
- URL-encode query parameters for special characters in usernames
- Lazy TR-064 initialization — exporter starts even when FritzBox is unreachable

### Documentation & Links
- https://github.com/fabianwimberger/fritzbox-monitoring

## [v1.1.0] - 2026-05-08

Exposes a new metric for joining MAC addresses to host names/IPs, fixes MAC casing for OpenWrt compatibility, and rounds out routine maintenance.

### Features

- New ``fritzbox_lan_host`` metric exposes MAC to name/IP mappings for joining with other exporters

### Fixes

- Emit MAC addresses in uppercase to match OpenWrt convention
- Pin dependencies to exact versions in ``requirements.txt``

### Documentation

- Added non-affiliation disclaimer for AVM/FRITZ!Box

### CI

- Added Dependabot configuration for Docker, GitHub Actions, and pip

### Dependencies

- Bump fritzconnection from 1.13.0 to 1.15.1
- Bump prometheus-client from 0.20.0 to 0.25.0
- Bump requests from 2.31.0 to 2.33.1
- Bump pingparsing from 1.4.0 to 1.4.2

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)

## [v1.0.0] - 2026-04-25

First official release. Prometheus exporter for AVM FritzBox cable modems with a ready-to-import Grafana dashboard. Scrapes DOCSIS signal quality, connection speeds, and ping latency so intermittent cable issues actually leave a trace.

### Features

- **DOCSIS signal metrics** — upstream/downstream power levels, SNR, modulation (QAM), frequencies, latency
- **Error tracking** — corrected and uncorrected downstream error counters, persisted across restarts
- **Connection speeds** — real-time upload/download and max link rates via TR-064
- **Ping monitoring** — RTT measurements to a configurable target
- **Grafana dashboard** — ready-to-import dashboard included
- **Docker** — lightweight Alpine-based image

### Quick Start

```bash
git clone https://github.com/fabianwimberger/fritzbox-monitoring.git
cd fritzbox-monitoring
cp .env.example .env
# edit .env with your FritzBox credentials, then:
docker compose up -d
```

Metrics on `http://localhost:8000/metrics`. Grafana dashboard JSON in the repo.

### Notes

- Tested with AVM FritzBox cable modems (DOCSIS); not all values are exposed on every firmware
- Requires TR-064 enabled on the FritzBox

### Documentation & Links

- [README](https://github.com/fabianwimberger/fritzbox-monitoring#readme)
