#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume Cloud Connectivity Parser
Tracks cloud connection status, MQTT, and communication with Plume backend
"""

import re
import sys
import io
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def parse_cloud_connectivity(log_dir):
    """Analyze Plume cloud connectivity and MQTT status"""
    
    connectivity = {
        'mqtt_connects': [],
        'mqtt_disconnects': [],
        'cloud_syncs': [],
        'certificate_issues': [],
        'connection_errors': [],
        'current_status': 'Unknown',
        'last_successful_sync': None,
        'controller_ip': None
    }
    
    log_dir = Path(log_dir)
    
    # Parse all messages files
    for messages_file in sorted(log_dir.glob('messages_*')):
        try:
            with open(messages_file, 'r', errors='ignore') as f:
                for line in f:
                    timestamp = line[:15] if len(line) > 15 else ''
                    
                    # MQTT Publishing (indicates active connection and sync)
                    if 'MQTT: Publishing' in line:
                        connectivity['cloud_syncs'].append({
                            'timestamp': timestamp,
                            'line': line.strip()
                        })
                        connectivity['current_status'] = 'Connected'
                        connectivity['last_successful_sync'] = timestamp
                    
                    # MQTT connection events
                    if 'mqtt' in line.lower():
                        if 'connect' in line.lower() and 'disconnect' not in line.lower():
                            connectivity['mqtt_connects'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                            connectivity['current_status'] = 'Connected'
                        elif 'disconnect' in line.lower():
                            connectivity['mqtt_disconnects'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                            connectivity['current_status'] = 'Disconnected'
                    
                    # OVSDB sync events
                    if 'OVSDB' in line:
                        if any(x in line for x in ['MON', 'upd', 'Update']):
                            connectivity['cloud_syncs'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                            if not connectivity['last_successful_sync']:
                                connectivity['last_successful_sync'] = timestamp
                    
                    # Certificate/SSL issues
                    if any(x in line.lower() for x in ['certificate', 'cert', 'ssl', 'tls']):
                        if any(x in line.lower() for x in ['error', 'fail', 'invalid', 'expired']):
                            connectivity['certificate_issues'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                    
                    # Connection errors
                    if 'cloud' in line.lower() or 'controller' in line.lower() or 'ovsdb' in line.lower():
                        if any(x in line.lower() for x in ['error', 'fail', 'timeout', 'unreachable']):
                            connectivity['connection_errors'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
        except:
            pass
    
    # Check OVSDB dump for controller info
    ovsdb_file = log_dir / 'ovsdb-client_dump'
    if ovsdb_file.exists():
        try:
            with open(ovsdb_file, 'r', errors='ignore') as f:
                content = f.read(200000)  # Read first 200KB
                # Look for ssl: URLs (manager_addr or redirector_addr)
                ssl_match = re.search(r'ssl:([^:"\s]+):', content)
                if ssl_match:
                    connectivity['controller_ip'] = ssl_match.group(1)
        except:
            pass
    
    return connectivity

def print_cloud_summary(conn):
    """Print formatted cloud connectivity summary"""
    
    print("=" * 70)
    print("PLUME CLOUD CONNECTIVITY STATUS")
    print("=" * 70)
    
    print(f"\nCurrent Status:          {conn['current_status']}")
    print(f"Controller IP:           {conn['controller_ip'] or 'Unknown'}")
    print(f"Last Successful Sync:    {conn['last_successful_sync'] or 'Unknown'}")
    
    print(f"\n--- CONNECTION STATISTICS ---")
    print(f"MQTT Connects:           {len(conn['mqtt_connects'])}")
    print(f"MQTT Disconnects:        {len(conn['mqtt_disconnects'])}")
    print(f"Cloud Syncs:             {len(conn['cloud_syncs'])}")
    print(f"Certificate Issues:      {len(conn['certificate_issues'])}")
    print(f"Connection Errors:       {len(conn['connection_errors'])}")
    
    # Recent MQTT activity
    if conn['mqtt_connects'] or conn['mqtt_disconnects']:
        print(f"\n--- RECENT MQTT ACTIVITY ---")
        
        all_events = []
        for event in conn['mqtt_connects']:
            all_events.append(('CONNECT', event['timestamp'], event['line']))
        for event in conn['mqtt_disconnects']:
            all_events.append(('DISCONNECT', event['timestamp'], event['line']))
        
        all_events.sort(key=lambda x: x[1])
        
        # Show 30 if there are disconnects, otherwise show 10
        num_to_show = 30 if conn['mqtt_disconnects'] else 10
        print(f"\nLast {num_to_show} MQTT connection events:")
        for event_type, timestamp, line in all_events[-num_to_show:]:
            print(f"  [{event_type:10}] {timestamp} - {line[:100]}")
    
    # Show recent cloud syncs if no MQTT connection events
    elif conn['cloud_syncs']:
        print(f"\n--- RECENT CLOUD SYNC ACTIVITY ---")
        print(f"Total sync events: {len(conn['cloud_syncs'])}")
        print("\nLast 10 sync events:")
        for sync in conn['cloud_syncs'][-10:]:
            print(f"  {sync['timestamp']}: {sync['line'][:100]}")
    
    # Certificate issues
    if conn['certificate_issues']:
        print(f"\n--- CERTIFICATE ISSUES ---")
        print(f"Total: {len(conn['certificate_issues'])}")
        print("\nRecent issues:")
        for issue in conn['certificate_issues'][-5:]:
            print(f"  {issue['timestamp']} - {issue['line'][:100]}")
    
    # Connection errors
    if conn['connection_errors']:
        print(f"\n--- CONNECTION ERRORS ---")
        print(f"Total: {len(conn['connection_errors'])}")
        print("\nRecent errors (last 30):")
        for error in conn['connection_errors'][-30:]:
            print(f"  {error['timestamp']} - {error['line'][:100]}")
    
    # Action recommendations
    print(f"\n--- RECOMMENDED ACTIONS ---")
    issues_found = False
    
    if conn['current_status'] == 'Disconnected':
        issues_found = True
        print("  WARNING: Device Currently Disconnected from Cloud:")
        print("    - Check WAN/Internet connectivity")
        print("    - Verify DNS resolution is working")
        print("    - Check firewall rules (ports 443, 8883 for MQTT)")
        print("    - Review connection errors above for specific issues")
    
    if conn['mqtt_disconnects'] and len(conn['mqtt_disconnects']) > len(conn['mqtt_connects']):
        issues_found = True
        print("  WARNING: More Disconnects than Connects:")
        print("    - Possible network instability")
        print("    - Check WAN connection quality")
        print("    - Look for intermittent internet outages")
    
    if conn['certificate_issues']:
        issues_found = True
        print(f"  WARNING: Certificate Issues Detected ({len(conn['certificate_issues'])} events):")
        print("    - CRITICAL: Escalate to Plume Support immediately")
        print("    - Do not attempt local fixes")
        print("    - Device may need certificate renewal/update")
    
    if conn['last_successful_sync']:
        # Check if last sync was recent (should be within minutes)
        pass  # Timestamp comparison would require parsing
    else:
        issues_found = True
        print("  WARNING: No Successful Syncs Detected:")
        print("    - Device may never have connected to cloud")
        print("    - Check provisioning/activation status")
        print("    - Verify device is registered to correct account")
    
    if len(conn['connection_errors']) > 50:
        issues_found = True
        print(f"  WARNING: High Number of Connection Errors ({len(conn['connection_errors'])}):")
        print("    - Review error messages above")
        print("    - May indicate DNS, firewall, or routing issues")
        print("    - Check for specific error patterns")
    
    if conn['cloud_syncs'] and len(conn['cloud_syncs']) > 1000:
        print(f"  OK: Active Cloud Sync: {len(conn['cloud_syncs'])} sync events")
        print("    Device is actively communicating with Plume cloud")
    
    if not issues_found:
        print("  OK: No issues detected - cloud connectivity appears healthy")
        print("    Device is successfully connected and syncing")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_cloud_connectivity.py <log_directory>")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    connectivity = parse_cloud_connectivity(log_dir)
    print_cloud_summary(connectivity)

if __name__ == "__main__":
    main()
