# Plume/OpenSync Diagnostic Suite

A comprehensive Python-based diagnostic toolset for analyzing Plume Frontline (OpenSync) log bundles from residential gateways and SuperPods. Designed for Network Operations Center (NOC) use by ISPs and MSPs.

## Overview

This suite provides detailed analysis of device health, WiFi performance, client connectivity, cloud communication, and network traffic for OpenSync-based residential gateways including:

- **Evolution Digital**: EVO6700AP, EVO6700AP2, EVO1840, AR1334E
- **Plume**: SuperPod, SuperPod AX
- **Calix**: GigaSpire series (OpenSync-based)
- **Zyxel**: EX-series gateways

## Features

### Core Diagnostic Modules

1. **Device Overview** (`plume_device_overview.py`)
   - Device model, firmware, and hardware identification
   - MAC address, serial number, and Node ID extraction
   - Uptime and OpenSync version reporting

2. **System Health** (`plume_system_health.py`)
   - CPU load average monitoring
   - Memory usage analysis
   - Process crash detection
   - Kernel error tracking
   - OOM (Out of Memory) event detection
   - Temperature monitoring
   - Reboot event identification

3. **WiFi Statistics** (`plume_wifi_stats.py`)
   - Radio configuration (channel, TX power, band)
   - Virtual Access Point (VAP/BSSID) listings
   - Active and offline client tracking with hostnames
   - Band steering event analysis
   - Roaming event tracking
   - WiFi error/warning detection

4. **Cloud Connectivity** (`plume_cloud_connectivity.py`)
   - MQTT connection/disconnection tracking
   - Cloud sync event monitoring
   - Controller IP extraction
   - Certificate/SSL issue detection
   - Connection error analysis

5. **Client Diagnostics** (`plume_client_diagnostics.py`)
   - Per-client connection history
   - Authentication failure tracking
   - Signal quality (SNR) analysis
   - Band steering and roaming behavior
   - Network-wide client stability assessment
   - Infrastructure MAC filtering

6. **Traffic Analyzer** (`plume_traffic_analyzer.py`)
   - Network-wide traffic summaries
   - Per-device bandwidth usage
   - Application/service detection (HTTP/HTTPS, gaming, streaming, VoIP, etc.)
   - DNS query analysis
   - Cloud provider identification (AWS, Google Cloud)
   - Peak usage hour analysis (configurable timezone)
   - Protocol distribution

7. **Traffic Deep Dive** (`plume_traffic_deep_dive.py`)
   - Connection-by-connection analysis using conntrack data
   - Security threat detection with configurable port definitions
   - Malware C2 port identification
   - P2P/BitTorrent detection
   - Insecure protocol warnings (Telnet, FTP)
   - Port scanning detection
   - Bandwidth summaries per device

8. **Full Diagnostics** (`plume_full_diagnostics.py`)
   - Master script that runs all modules sequentially
   - Unified comprehensive report generation

## Installation

### Requirements

- Python 3.6 or higher
- No external dependencies (uses only Python standard library)

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/plume-diagnostics-suite.git
cd plume-diagnostics-suite

# Make scripts executable (Linux/Mac)
chmod +x *.py

# Windows: No additional setup needed
```

## Usage

### Running Individual Modules

```bash
# Device overview
python3 plume_device_overview.py /path/to/logpull-bundle/

# System health check
python3 plume_system_health.py /path/to/logpull-bundle/

# WiFi statistics
python3 plume_wifi_stats.py /path/to/logpull-bundle/

# Cloud connectivity
python3 plume_cloud_connectivity.py /path/to/logpull-bundle/

# Client diagnostics (all clients)
python3 plume_client_diagnostics.py /path/to/logpull-bundle/

# Client diagnostics (specific MAC)
python3 plume_client_diagnostics.py /path/to/logpull-bundle/ AA:BB:CC:DD:EE:FF

# Traffic analysis
python3 plume_traffic_analyzer.py /path/to/logpull-bundle/

# Deep traffic analysis with security detection
python3 plume_traffic_deep_dive.py /path/to/logpull-bundle/
```

### Running Full Diagnostic Suite

```bash
# Complete analysis (all modules)
python3 plume_full_diagnostics.py /path/to/logpull-bundle/

# With specific client focus
python3 plume_full_diagnostics.py /path/to/logpull-bundle/ AA:BB:CC:DD:EE:FF

# Save output to file
python3 plume_full_diagnostics.py /path/to/logpull-bundle/ > diagnostics_report.txt
```

## Configuration

### Suspicious Ports (Traffic Deep Dive)

The `plume_traffic_deep_dive.py` script uses a configurable `suspicious_ports.json` file for threat detection. Create this file in the same directory as the scripts:

```json
{
  "suspicious_ports": {
    "4444": {
      "service": "Metasploit/Malware C2",
      "severity": "CRITICAL"
    },
    "23": {
      "service": "Telnet (Insecure)",
      "severity": "CRITICAL"
    },
    "6881": {
      "service": "BitTorrent",
      "severity": "WARNING"
    }
  },
  "known_ports": {
    "80": "HTTP (Web)",
    "443": "HTTPS (Secure Web)",
    "53": "DNS"
  }
}
```

Update this file with current threat intelligence from sources like:
- IANA Port Registry
- SANS Internet Storm Center
- MITRE ATT&CK
- Cisco Talos

### Timezone Configuration

Traffic Analyzer defaults to Central Time (CT). Modify the timezone in `plume_traffic_analyzer.py`:

```python
'timezone': 'CT'  # Change to 'ET', 'PT', 'MT', etc.
```

## Output Format

All scripts generate plain text output compatible with:
- Windows Notepad/Notepad++
- Linux terminal viewers
- Log analysis tools
- Copy/paste into ticketing systems

Output includes:
- ASCII-based formatting (no Unicode symbols for Windows compatibility)
- Actionable recommendations for NOC staff
- Color-free output for maximum compatibility

## Log Bundle Structure

The scripts expect Plume/OpenSync log bundles with the following structure:

```
logpull-YYYYMMDD-HHMMSS/
├── _tmp_dhcp.leases          # DHCP lease information
├── _proc_meminfo             # Memory statistics
├── _proc_loadavg             # CPU load
├── _proc_net_dev             # Network interface stats
├── conntrack_-L              # Active connection tracking
├── messages_*                # System log files
├── ovsdb-client_dump         # OVSDB database dump
├── wl_-i_wl*_assoclist       # Associated client lists
├── wl_-i_wl*_sta_info_*      # Client station info
└── ... (additional diagnostic files)
```

## Compatibility

### Tested Platforms
- **Evolution Digital**: EVO6700AP2, EVO1840, AR1334E
- **Plume**: SuperPod, SuperPod AX (WiFi 6)
- **Calix**: GigaSpire Blast u4/u4m
- **Zyxel**: EX5510-B0, EX3510-B0, EX7710-B0

### Operating Systems
- Windows 10/11 (cp1252 encoding support)
- Linux (any distribution with Python 3.6+)
- macOS

### Limitations
- **Calix log bundles**: Limited conntrack/netstat data availability. Calix relies on cloud-based analytics; full traffic analysis requires Calix Service Cloud REST API access (OAuth 2.0, partner-level credentials).

## Troubleshooting

### Common Issues

**"No data found in logs"**
- Verify log bundle path is correct
- Check that log files are uncompressed
- Ensure bundle contains expected file structure

**Encoding errors on Windows**
- Scripts include UTF-8 wrappers for Windows cp1252 compatibility
- If issues persist, ensure Python 3.6+ is installed

**Empty traffic analysis**
- Check for `conntrack_-L` file in bundle
- Verify `_tmp_dhcp.leases` exists for hostname mapping
- Some platforms may not include full connection tracking data

## Contributing

Contributions welcome! Please:
1. Test against real log bundles before submitting
2. Maintain Windows encoding compatibility
3. Follow existing code style
4. Update documentation for new features

## License

MIT License - see LICENSE file for details

## Author

Network Operations Center diagnostic tool development
Certifications: JNCIA-Junos, Calix CBE, CWNA, CWDP, Network+

## Acknowledgments

- Plume Frontline / OpenSync platform
- NOC engineers supporting ISP/MSP operations
- Threat intelligence sources: IANA, SANS, MITRE ATT&CK, Cisco Talos
