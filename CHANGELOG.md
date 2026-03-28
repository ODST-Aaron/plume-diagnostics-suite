# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-01-XX

### Added
- Initial release of Plume/OpenSync Diagnostic Suite
- Device Overview module (`plume_device_overview.py`)
  - Model, firmware, and hardware identification
  - MAC address and Node ID extraction
  - Uptime reporting
- System Health module (`plume_system_health.py`)
  - CPU load monitoring
  - Memory usage analysis
  - Process crash detection
  - Kernel error tracking
  - OOM event detection
  - Temperature monitoring
  - Reboot event identification
- WiFi Statistics module (`plume_wifi_stats.py`)
  - Radio configuration analysis
  - VAP/BSSID listings
  - Active and offline client tracking with hostnames
  - Band steering event analysis
  - Roaming event tracking
  - Infrastructure MAC filtering
- Cloud Connectivity module (`plume_cloud_connectivity.py`)
  - MQTT connection tracking
  - Cloud sync monitoring
  - Controller IP extraction from OVSDB
  - Certificate/SSL issue detection
  - Connection error analysis
- Client Diagnostics module (`plume_client_diagnostics.py`)
  - Per-client connection history
  - Authentication failure tracking
  - Signal quality (SNR) analysis
  - Band steering and roaming behavior
  - Network-wide client stability assessment
  - Infrastructure MAC filtering (broadcast, pod BSSIDs)
- Traffic Analyzer module (`plume_traffic_analyzer.py`)
  - Network-wide traffic summaries using conntrack and DHCP data
  - Per-device bandwidth usage
  - Application/service detection
  - DNS query analysis
  - Cloud provider identification (AWS, Google Cloud)
  - Peak usage hour analysis in 24-hour timezone format
  - Protocol distribution
- Traffic Deep Dive module (`plume_traffic_deep_dive.py`)
  - Connection-by-connection analysis
  - Security threat detection with configurable port definitions
  - Malware C2 port identification
  - P2P/BitTorrent detection
  - Insecure protocol warnings
  - Port scanning detection
  - Bandwidth summaries per device
- Full Diagnostics master script (`plume_full_diagnostics.py`)
  - Integrated execution of all modules
  - Unified report generation
- Windows cp1252 encoding compatibility across all scripts
- ASCII-based output formatting (no Unicode symbols)
- Configurable suspicious ports via JSON file
- Timezone-aware traffic peak hour analysis
- Comprehensive documentation (README, USAGE, CONTRIBUTING)
- MIT License

### Supported Platforms
- Evolution Digital: EVO6700AP, EVO6700AP2, EVO1840, AR1334E
- Plume: SuperPod, SuperPod AX (WiFi 6)
- Calix: GigaSpire series (OpenSync-based)
- Zyxel: EX-series gateways

### Known Limitations
- Calix log bundles may lack conntrack/netstat data
- Real-time threat intelligence requires manual configuration file updates
- Traffic analysis requires both conntrack_-L and _tmp_dhcp.leases files

[1.0.0]: https://github.com/yourusername/plume-diagnostics-suite/releases/tag/v1.0.0
