# Quick Start Guide

Get started with the Plume/OpenSync Diagnostic Suite in 5 minutes.

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/plume-diagnostics-suite.git
cd plume-diagnostics-suite

# Verify Python version (3.6 or higher required)
python3 --version

# Make scripts executable (Linux/Mac only)
chmod +x *.py

# Ready to use - no dependencies to install!
```

## Your First Analysis

```bash
# Run complete diagnostics on a log bundle
python3 plume_full_diagnostics.py /path/to/logpull-20250115-143022/

# Save output to file
python3 plume_full_diagnostics.py /path/to/logpull-bundle/ > report.txt
```

## Common Commands

```bash
# Quick device check
python3 plume_device_overview.py /path/to/logpull/

# System health
python3 plume_system_health.py /path/to/logpull/

# WiFi performance
python3 plume_wifi_stats.py /path/to/logpull/

# Cloud connectivity
python3 plume_cloud_connectivity.py /path/to/logpull/

# All clients
python3 plume_client_diagnostics.py /path/to/logpull/

# Specific client (replace with actual MAC)
python3 plume_client_diagnostics.py /path/to/logpull/ AA:BB:CC:DD:EE:FF

# Traffic analysis
python3 plume_traffic_analyzer.py /path/to/logpull/

# Security scan
python3 plume_traffic_deep_dive.py /path/to/logpull/
```

## What to Look For

### ✓ Healthy Device
- Memory usage < 85%
- CPU load < 4.0
- Cloud status: Connected
- Last sync: Recent
- No kernel errors or OOM events
- WiFi channels: 1, 6, or 11 (2.4GHz)

### ⚠ Warning Signs
- Memory usage 85-95%
- CPU load 4.0-6.0
- Frequent MQTT disconnects
- High band steering (>500 events)
- Certificate issues
- Excessive roaming (>1000 events)

### 🚨 Critical Issues
- Memory usage > 95%
- CPU load > 6.0
- OOM events present
- No successful cloud syncs
- Kernel panics or crashes
- Malware C2 ports detected
- Process crashes

## Customization

### Security Threat Detection

```bash
# Copy example configuration
cp suspicious_ports.example.json suspicious_ports.json

# Edit with your threat intelligence
nano suspicious_ports.json

# Run security scan
python3 plume_traffic_deep_dive.py /path/to/logpull/
```

### Timezone for Traffic Analysis

Edit `plume_traffic_analyzer.py`:

```python
# Find this line (around line 26)
'timezone': 'CT'  # Change to 'ET', 'PT', 'MT', etc.
```

## Troubleshooting

**"No data found"**
- Check bundle path is correct
- Verify files are uncompressed
- Ensure bundle contains messages* files

**"Encoding errors" (Windows)**
- Ensure Python 3.6+ is installed
- Scripts auto-handle UTF-8/cp1252 conversion

**"Script takes too long"**
- Run individual modules instead of full suite
- Very large bundles (>100MB) take longer

## Next Steps

- Read [USAGE.md](USAGE.md) for detailed examples
- See [CONTRIBUTING.md](CONTRIBUTING.md) to add features
- Check [README.md](README.md) for complete documentation

## Getting Help

1. Check [USAGE.md](USAGE.md) for examples
2. Review sample output in documentation
3. Open an issue on GitHub with:
   - Python version
   - Operating system
   - Device type (Evolution Digital, Plume, etc.)
   - Error message or unexpected behavior

## Quick Reference

| Module | Purpose |
|--------|---------|
| `plume_device_overview.py` | Device model, firmware, MAC, uptime |
| `plume_system_health.py` | CPU, memory, crashes, errors |
| `plume_wifi_stats.py` | Radios, clients, band steering |
| `plume_cloud_connectivity.py` | MQTT, cloud sync, certificates |
| `plume_client_diagnostics.py` | Individual client analysis |
| `plume_traffic_analyzer.py` | Bandwidth, services, protocols |
| `plume_traffic_deep_dive.py` | Security scan, connections |
| `plume_full_diagnostics.py` | All modules combined |

---

**Need more details?** See [USAGE.md](USAGE.md) for comprehensive examples and scenarios.
