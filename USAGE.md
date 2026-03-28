# Usage Examples

This document provides practical examples of using the Plume/OpenSync Diagnostic Suite.

## Basic Usage

### Analyzing a Single Log Bundle

```bash
# Navigate to log bundle directory
cd /path/to/downloads/logpull-20250115-143022/

# Or specify path explicitly
python3 /path/to/scripts/plume_full_diagnostics.py /path/to/logpull-20250115-143022/
```

### Running Individual Modules

```bash
# Check device info quickly
python3 plume_device_overview.py logpull-20250115-143022/

# Monitor system health
python3 plume_system_health.py logpull-20250115-143022/

# Review WiFi performance
python3 plume_wifi_stats.py logpull-20250115-143022/

# Check cloud connectivity
python3 plume_cloud_connectivity.py logpull-20250115-143022/

# Analyze all clients
python3 plume_client_diagnostics.py logpull-20250115-143022/

# Focus on specific client (by MAC)
python3 plume_client_diagnostics.py logpull-20250115-143022/ AA:BB:CC:DD:EE:FF
```

## Common Scenarios

### Scenario 1: "Customer says WiFi is slow"

```bash
# Step 1: Check WiFi configuration and client load
python3 plume_wifi_stats.py logpull-XXXXXX/

# Look for:
# - High client count (>40)
# - Excessive band steering or roaming
# - Channel overlap (2.4GHz not on 1, 6, or 11)
# - Low TX power

# Step 2: Check system health
python3 plume_system_health.py logpull-XXXXXX/

# Look for:
# - High CPU load (>4.0)
# - High memory usage (>85%)
# - OOM events

# Step 3: Analyze traffic patterns
python3 plume_traffic_analyzer.py logpull-XXXXXX/

# Look for:
# - Bandwidth hogs
# - Heavy streaming or gaming
# - Excessive smart home device traffic
```

### Scenario 2: "Device keeps going offline"

```bash
# Step 1: Check cloud connectivity
python3 plume_cloud_connectivity.py logpull-XXXXXX/

# Look for:
# - Frequent MQTT disconnects
# - Certificate issues
# - No successful syncs
# - Connection errors

# Step 2: Check system stability
python3 plume_system_health.py logpull-XXXXXX/

# Look for:
# - Kernel errors
# - Process crashes
# - Reboot events
# - OOM kills
```

### Scenario 3: "Specific device won't connect"

```bash
# Analyze the specific client
python3 plume_client_diagnostics.py logpull-XXXXXX/ AA:BB:CC:DD:EE:FF

# Look for:
# - Authentication failures
# - High disconnect rate
# - Low SNR (<15 dB)
# - Excessive band steering
```

### Scenario 4: "Security concern - unusual traffic"

```bash
# Run deep traffic analysis
python3 plume_traffic_deep_dive.py logpull-XXXXXX/

# Look for:
# - Connections to malware C2 ports (4444, etc.)
# - Outbound RDP (3389) to external IPs
# - P2P/BitTorrent traffic
# - Port scanning attempts
# - High DNS volume (tunneling)

# Cross-reference with traffic analyzer
python3 plume_traffic_analyzer.py logpull-XXXXXX/

# Look for:
# - Excessive DNS queries from single device
# - Unknown cloud destinations
# - Unusual protocols
```

## Saving and Sharing Reports

### Save Full Report to File

```bash
# Generate complete diagnostics and save to file
python3 plume_full_diagnostics.py logpull-XXXXXX/ > report_$(date +%Y%m%d_%H%M%S).txt

# With specific client analysis
python3 plume_full_diagnostics.py logpull-XXXXXX/ AA:BB:CC:DD:EE:FF > client_report.txt
```

### Extract Specific Sections

```bash
# Save only WiFi stats
python3 plume_wifi_stats.py logpull-XXXXXX/ > wifi_analysis.txt

# Save only traffic analysis
python3 plume_traffic_analyzer.py logpull-XXXXXX/ > traffic_report.txt

# Save security analysis
python3 plume_traffic_deep_dive.py logpull-XXXXXX/ > security_scan.txt
```

## Batch Processing

### Analyze Multiple Log Bundles

```bash
#!/bin/bash
# analyze_all.sh

for bundle in logpull-*/; do
    echo "Processing $bundle"
    python3 plume_full_diagnostics.py "$bundle" > "reports/$(basename $bundle).txt"
done
```

### Extract Key Metrics from Multiple Bundles

```bash
#!/bin/bash
# quick_check.sh

for bundle in logpull-*/; do
    echo "=== $(basename $bundle) ==="
    python3 plume_device_overview.py "$bundle" | grep -E "(Model|Firmware|MAC)"
    python3 plume_system_health.py "$bundle" | grep -E "(Memory|CPU|WARNING)"
    echo ""
done
```

## Advanced Usage

### Customizing Security Detection

```bash
# Copy example config
cp suspicious_ports.example.json suspicious_ports.json

# Edit with your organization's threat intelligence
nano suspicious_ports.json

# Run deep dive with custom config
python3 plume_traffic_deep_dive.py logpull-XXXXXX/
```

### Timezone Adjustment for Traffic Analysis

Edit `plume_traffic_analyzer.py`:

```python
# Line ~26
'timezone': 'ET'  # Change from 'CT' to your timezone
```

### Filtering Output

```bash
# Show only warnings and critical issues
python3 plume_full_diagnostics.py logpull-XXXXXX/ | grep -E "(WARNING|CRITICAL)"

# Show only client info
python3 plume_client_diagnostics.py logpull-XXXXXX/ | grep -A 5 "Client MAC"

# Show only security flags
python3 plume_traffic_deep_dive.py logpull-XXXXXX/ | grep -A 10 "SECURITY FLAGS"
```

## Troubleshooting Common Issues

### "No data found in logs"

```bash
# Verify bundle structure
ls -la logpull-XXXXXX/

# Check for key files
ls logpull-XXXXXX/ | grep -E "(messages|dhcp.leases|conntrack)"

# Verify files are not empty
wc -l logpull-XXXXXX/messages*
```

### "Script hangs or takes too long"

```bash
# Check bundle size
du -sh logpull-XXXXXX/

# Large bundles (>100MB) may take longer
# Consider running individual modules instead of full suite
```

### "Encoding errors on Windows"

```powershell
# Ensure Python 3.6+ is installed
python --version

# Run with explicit encoding
python -X utf8 plume_full_diagnostics.py logpull-XXXXXX\
```

## Integration with Ticketing Systems

### ServiceNow / Jira

```bash
# Generate report
python3 plume_full_diagnostics.py logpull-XXXXXX/ > report.txt

# Attach report.txt to ticket
# Or copy/paste relevant sections
```

### Email Reports

```bash
# Generate and email (Linux)
python3 plume_full_diagnostics.py logpull-XXXXXX/ > report.txt
mail -s "Diagnostic Report - Customer XYZ" engineer@example.com < report.txt

# Or compress first
python3 plume_full_diagnostics.py logpull-XXXXXX/ | gzip > report.txt.gz
```

## Performance Tips

1. **Run individual modules** for quick checks instead of full suite
2. **Use grep/filters** to extract relevant sections from large reports
3. **Delete old log bundles** to save disk space after analysis
4. **Run during off-hours** for very large bundles (>200MB)
5. **Focus on specific clients** when possible to reduce processing time

## Quick Reference Card

```
Device Info:      plume_device_overview.py <bundle>
System Health:    plume_system_health.py <bundle>
WiFi Stats:       plume_wifi_stats.py <bundle>
Cloud Check:      plume_cloud_connectivity.py <bundle>
All Clients:      plume_client_diagnostics.py <bundle>
One Client:       plume_client_diagnostics.py <bundle> <MAC>
Traffic Summary:  plume_traffic_analyzer.py <bundle>
Security Scan:    plume_traffic_deep_dive.py <bundle>
Full Report:      plume_full_diagnostics.py <bundle>
```
