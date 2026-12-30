# Metrics

[README](../README.md) · **Metrics**

The exporter serves these on `/metrics`, together with the default `process_*` and `python_*` metrics of the Prometheus client. A scrape returns the values of the previous read.

## DOCSIS upstream

| Metric | Labels | Description |
|--------|--------|-------------|
| `fritzbox_docsis_upstream_power_level_dbmv` | `channel_id` | Power level (dBmV) |
| `fritzbox_docsis_upstream_frequency_hz` | `channel_id` | Frequency (Hz) |
| `fritzbox_docsis_upstream_modulation_qam` | `channel_id` | Modulation (QAM) |
| `fritzbox_docsis_upstream_multiplex_info` | `channel_id`, `multiplex` | Value: 1 = ATDMA, 2 = SCDMA, 3 = TDMA, 0 = other |

## DOCSIS downstream

| Metric | Labels | Description |
|--------|--------|-------------|
| `fritzbox_docsis_downstream_power_level_dbmv` | `channel_id` | Power level (dBmV) |
| `fritzbox_docsis_downstream_frequency_hz` | `channel_id` | Frequency (Hz) |
| `fritzbox_docsis_downstream_modulation_qam` | `channel_id` | Modulation (QAM) |
| `fritzbox_docsis_downstream_snr_db` | `channel_id` | The FritzBox's MSE value (dB), a negative number |
| `fritzbox_docsis_downstream_latency_ms` | `channel_id` | Latency (ms) |
| `fritzbox_docsis_downstream_corrected_errors_total` | `channel_id` | Counter: corrected errors since the exporter started |
| `fritzbox_docsis_downstream_uncorrected_errors_total` | `channel_id` | Counter: uncorrected errors since the exporter started |

A channel appears in the error counters after its first counted error.

## Exporter state

| Metric | Description |
|--------|-------------|
| `fritzbox_up` | `1` after a successful DOCSIS read, `0` after a failed one. A failed login leaves the last value |
| `fritzbox_scrape_duration_seconds` | Duration of the last read |

## Connection speeds

| Metric | Description |
|--------|-------------|
| `fritzbox_connection_upload_speed_bps` | Current upload speed (bit/s) |
| `fritzbox_connection_download_speed_bps` | Current download speed (bit/s) |
| `fritzbox_connection_upload_max_bps` | Maximum upload link rate (bit/s) |
| `fritzbox_connection_download_max_bps` | Maximum download link rate (bit/s) |

## Ping

| Metric | Labels | Description |
|--------|--------|-------------|
| `fritzbox_ping_rtt_avg_ms` | `target` | Average round-trip time (ms) |
| `fritzbox_ping_rtt_min_ms` | `target` | Minimum round-trip time (ms) |
| `fritzbox_ping_rtt_max_ms` | `target` | Maximum round-trip time (ms) |

## LAN hosts

| Metric | Labels | Description |
|--------|--------|-------------|
| `fritzbox_lan_host` | `mac`, `name`, `ip`, `interface` | `1` when the FritzBox reports the host as active, otherwise `0` |
