#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume Client Diagnostics
Detailed analysis of individual client connections and issues
"""

import re
import sys
import io
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def parse_client_data(log_dir):
    """Parse client connection data from logs"""
    
    clients = defaultdict(lambda: {
        'mac': '',
        'hostname': None,
        'online': False,
        'connections': [],
        'disconnections': [],
        'band_steers': [],
        'roaming': [],
        'auth_failures': [],
        'dhcp_events': [],
        'rate_info': [],
        'signal_quality': [],
        'last_seen': None,
        'is_infrastructure': False,
        'infra_type': None
    })
    
    log_dir = Path(log_dir)
    
    # Get hostnames from DHCP leases
    dhcp_leases = log_dir / '_tmp_dhcp.leases'
    if dhcp_leases.exists():
        try:
            with open(dhcp_leases, 'r') as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4:
                        mac = parts[1].upper()
                        hostname = parts[3] if parts[3] != '*' else None
                        if hostname:
                            clients[mac]['hostname'] = hostname
        except:
            pass
    
    # Identify infrastructure MACs
    infrastructure_macs = {
        '00:00:00:00:00:00': 'Broadcast Address',
        'FF:FF:FF:FF:FF:FF': 'Broadcast Address',
    }
    
    # Parse messages files for client events
    for messages_file in sorted(log_dir.glob('messages_*')):
        try:
            with open(messages_file, 'r', errors='ignore') as f:
                for line in f:
                    timestamp = line[:15] if len(line) > 15 else ''
                    
                    # Extract hostnames from DHCP messages
                    if 'DHCP' in line:
                        hostname_match = re.search(r'DHCP\w*\([^)]+\)\s+\S+\s+([0-9A-Fa-f:]+)\s+(\S+)', line)
                        if hostname_match:
                            mac = hostname_match.group(1).upper()
                            hostname = hostname_match.group(2)
                            if hostname and hostname not in ['*', '(null)']:
                                clients[mac]['hostname'] = hostname
                    
                    # Extract MAC addresses
                    mac_matches = re.findall(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', line)
                    
                    for mac in mac_matches:
                        mac = mac.upper()
                        clients[mac]['mac'] = mac
                        clients[mac]['last_seen'] = timestamp
                        
                        # Check if infrastructure MAC
                        if mac in infrastructure_macs:
                            clients[mac]['is_infrastructure'] = True
                            clients[mac]['infra_type'] = infrastructure_macs[mac]
                        
                        # Check for pod/backhaul BSSIDs (appear in steering but not as client associations)
                        if 'bssid' in line.lower() and 'candidate' in line.lower():
                            # Likely a backhaul or neighboring pod BSSID
                            if mac not in clients[mac]['connections']:
                                clients[mac]['is_infrastructure'] = True
                                clients[mac]['infra_type'] = 'Pod/Backhaul BSSID'
                        
                        # Connection/association events
                        if any(x in line.lower() for x in ['associated', 'connected']) and 'STA' in line:
                            if 'disassoc' not in line.lower() and 'deauth' not in line.lower():
                                clients[mac]['connections'].append({
                                    'timestamp': timestamp,
                                    'line': line.strip()
                                })
                                clients[mac]['online'] = True
                        
                        # Disconnection events
                        if any(x in line.lower() for x in ['disassociat', 'disconnect', 'deauth']) and 'STA' in line:
                            clients[mac]['disconnections'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                        
                        # Band steering
                        if 'steer' in line.lower() and 'sta:' in line.lower():
                            clients[mac]['band_steers'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                        
                        # Roaming (BTM requests)
                        if 'btm' in line.lower() and 'sta:' in line.lower():
                            clients[mac]['roaming'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                        
                        # Auth failures
                        if any(x in line.lower() for x in ['auth fail', 'authentication failed']):
                            clients[mac]['auth_failures'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                        
                        # DHCP events
                        if 'dhcp' in line.lower() and mac in line:
                            clients[mac]['dhcp_events'].append({
                                'timestamp': timestamp,
                                'line': line.strip()
                            })
                        
                        # SNR/Signal quality
                        if mac in line:
                            snr_match = re.search(r'snr[:\s]+(\d+)', line, re.IGNORECASE)
                            if snr_match:
                                clients[mac]['signal_quality'].append({
                                    'timestamp': timestamp,
                                    'snr': int(snr_match.group(1)),
                                    'line': line.strip()
                                })
        except:
            pass
    
    # Check currently associated clients from assoclist files
    for assoc_file in log_dir.glob('wl_-i_*_assoclist'):
        try:
            with open(assoc_file, 'r') as f:
                content = f.read()
                macs = re.findall(r'([0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2})', content, re.IGNORECASE)
                for mac in macs:
                    mac = mac.upper()
                    if mac in clients:
                        clients[mac]['online'] = True
        except:
            pass
    
    # Parse sta_info files for detailed client info
    for sta_file in log_dir.glob('wl_-i_*_sta_info_*'):
        try:
            # Extract MAC from filename
            parts = sta_file.name.split('_')
            if len(parts) >= 5:
                mac = parts[-1].replace('_', ':').upper()
                # Ensure it's a valid MAC format
                if len(mac) == 17:
                    clients[mac]['online'] = True
                    with open(sta_file, 'r') as f:
                        content = f.read()
                        # Look for rate info
                        rate_match = re.search(r'rate of last tx pkt[:\s]+(\d+)', content, re.IGNORECASE)
                        if rate_match:
                            clients[mac]['rate_info'].append({
                                'timestamp': 'snapshot',
                                'line': f"TX Rate: {rate_match.group(1)} Mbps"
                            })
        except:
            pass
    
    return clients

def print_client_summary(clients, target_mac=None):
    """Print client diagnostics"""
    
    print("=" * 70)
    print("PLUME CLIENT DIAGNOSTICS")
    print("=" * 70)
    
    if target_mac:
        # Single client detail
        target_mac = target_mac.upper()
        if target_mac in clients:
            client = clients[target_mac]
            hostname = client['hostname'] or 'Hostname Unknown'
            print(f"\nClient MAC: {client['mac']} ({hostname})")
            print(f"Status: {'ONLINE' if client['online'] else 'OFFLINE'}")
            
            if client['is_infrastructure']:
                print(f"Type: {client['infra_type']}")
            
            print(f"\nConnection Summary:")
            print(f"  Total Connections:     {len(client['connections'])}")
            print(f"  Total Disconnections:  {len(client['disconnections'])}")
            print(f"  Band Steers:           {len(client['band_steers'])}")
            print(f"  Roaming Events:        {len(client['roaming'])}")
            print(f"  Auth Failures:         {len(client['auth_failures'])}")
            print(f"  DHCP Events:           {len(client['dhcp_events'])}")
            
            if client['signal_quality']:
                snr_values = [s['snr'] for s in client['signal_quality']]
                avg_snr = sum(snr_values) / len(snr_values)
                print(f"\n  Average SNR:           {avg_snr:.1f} dB")
                print(f"  Min SNR:               {min(snr_values)} dB")
                print(f"  Max SNR:               {max(snr_values)} dB")
            
            # Recent events
            if client['connections']:
                print(f"\n--- RECENT CONNECTIONS (last 5) ---")
                for event in client['connections'][-5:]:
                    print(f"  {event['timestamp']}: {event['line'][:80]}")
            
            if client['disconnections']:
                print(f"\n--- RECENT DISCONNECTIONS (last 5) ---")
                for event in client['disconnections'][-5:]:
                    print(f"  {event['timestamp']}: {event['line'][:80]}")
            
            if client['auth_failures']:
                print(f"\n--- AUTHENTICATION FAILURES ---")
                for event in client['auth_failures']:
                    print(f"  {event['timestamp']}: {event['line'][:80]}")
            
            # Recommendations for this client
            print(f"\n--- RECOMMENDED ACTIONS ---")
            issues_found = False
            
            if client['auth_failures']:
                issues_found = True
                print("  WARNING: Auth Failures Detected:")
                print("    - Verify client has correct WiFi password")
                print("    - Check for WPA2/WPA3 compatibility issues")
                print("    - Verify MAC filtering is not blocking device")
            
            disconn_ratio = len(client['disconnections']) / max(len(client['connections']), 1)
            if disconn_ratio > 1.5:
                issues_found = True
                print("  WARNING: High Disconnect Rate:")
                print("    - Check signal strength (SNR should be > 15 dB)")
                print("    - Device may be at edge of coverage")
                print("    - Consider adding another pod or relocating existing")
            
            if len(client['band_steers']) > 50:
                issues_found = True
                print("  WARNING: Excessive Band Steering:")
                print("    - Device may be at boundary between 2.4/5 GHz coverage")
                print("    - Check for interference or weak signal")
                print("    - May indicate coverage gap")
            
            if client['signal_quality']:
                avg_snr = sum([s['snr'] for s in client['signal_quality']]) / len(client['signal_quality'])
                if avg_snr < 15:
                    issues_found = True
                    print("  WARNING: Weak Signal (Low SNR):")
                    print(f"    - Average SNR is {avg_snr:.1f} dB (should be > 15 dB)")
                    print("    - Move pod closer to device or add additional pod")
                    print("    - Check for sources of interference")
            
            if not issues_found:
                print("  OK: No issues detected - client behavior appears normal")
        else:
            print(f"\nClient {target_mac} not found in logs")
    else:
        # Summary of all clients
        real_clients = {mac: data for mac, data in clients.items() if not data['is_infrastructure']}
        infra_clients = {mac: data for mac, data in clients.items() if data['is_infrastructure']}
        
        print(f"\nTotal unique clients: {len(real_clients)}")
        if infra_clients:
            print(f"Infrastructure MACs (excluded from client count): {len(infra_clients)}")
        
        # Online vs Offline
        online_clients = [mac for mac, data in real_clients.items() if data['online']]
        offline_clients = [mac for mac, data in real_clients.items() if not data['online']]
        
        print(f"\nOnline:  {len(online_clients)}")
        print(f"Offline: {len(offline_clients)}")
        
        # All clients sorted by activity
        sorted_clients = sorted(
            real_clients.items(),
            key=lambda x: len(x[1]['connections']) + len(x[1]['disconnections']),
            reverse=True
        )
        
        print(f"\n--- ALL CLIENTS ---")
        for i, (mac, data) in enumerate(sorted_clients, 1):
            hostname = data['hostname'] or 'Hostname Unknown'
            status = '[ONLINE]' if data['online'] else '[OFFLINE]'
            
            print(f"\n{i}. {mac} ({hostname}) {status}")
            print(f"   Connections: {len(data['connections'])}, Disconnections: {len(data['disconnections'])}")
            print(f"   Band Steers: {len(data['band_steers'])}, Roaming: {len(data['roaming'])}")
            if data['auth_failures']:
                print(f"   WARNING: Auth Failures: {len(data['auth_failures'])}")
        
        # Infrastructure MACs
        if infra_clients:
            print(f"\n--- INFRASTRUCTURE/SYSTEM MACS (Excluded from Client Count) ---")
            for mac, data in infra_clients.items():
                print(f"  {mac} - {data['infra_type']}")
        
        # Overall recommendations
        print(f"\n--- NETWORK-WIDE RECOMMENDED ACTIONS ---")
        issues_found = False
        
        # Check for clients with auth failures
        auth_fail_clients = [mac for mac, data in real_clients.items() if data['auth_failures']]
        if auth_fail_clients:
            issues_found = True
            print(f"  WARNING: {len(auth_fail_clients)} client(s) with authentication failures:")
            for mac in auth_fail_clients[:5]:
                hostname = real_clients[mac]['hostname'] or 'Unknown'
                print(f"    - {mac} ({hostname})")
            if len(auth_fail_clients) > 5:
                print(f"    ... and {len(auth_fail_clients) - 5} more")
            print("    Action: Check if WiFi password was recently changed")
            print("    Action: Verify security settings (WPA2 vs WPA3)")
        
        # Check for unstable clients
        unstable_clients = [mac for mac, data in real_clients.items() 
                          if len(data['disconnections']) > len(data['connections']) * 1.5]
        if unstable_clients:
            issues_found = True
            print(f"  WARNING: {len(unstable_clients)} unstable client(s) (disconnects >> connects):")
            for mac in unstable_clients[:5]:
                hostname = real_clients[mac]['hostname'] or 'Unknown'
                print(f"    - {mac} ({hostname})")
            if len(unstable_clients) > 5:
                print(f"    ... and {len(unstable_clients) - 5} more")
            print("    Action: Check coverage and signal strength for these devices")
            print("    Action: Consider adding pods or relocating existing pods")
        
        # Check for excessive roaming
        roaming_clients = [mac for mac, data in real_clients.items() if len(data['roaming']) > 100]
        if roaming_clients:
            issues_found = True
            print(f"  WARNING: {len(roaming_clients)} client(s) with excessive roaming (>100 events):")
            for mac in roaming_clients[:5]:
                hostname = real_clients[mac]['hostname'] or 'Unknown'
                print(f"    - {mac} ({hostname})")
            if len(roaming_clients) > 5:
                print(f"    ... and {len(roaming_clients) - 5} more")
            print("    Action: Check pod placement - may be too close together")
            print("    Action: Verify backhaul quality between pods")
        
        # Check client load
        total_online = len(online_clients)
        if total_online > 40:
            issues_found = True
            print(f"  WARNING: High client load: {total_online} clients online")
            print("    Action: Consider adding additional pods to distribute load")
        
        if not issues_found:
            print("  OK: No major issues detected across client base")
            print("    Network appears healthy with normal client behavior")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_client_diagnostics.py <log_directory> [client_mac]")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    target_mac = sys.argv[2] if len(sys.argv) > 2 else None
    
    clients = parse_client_data(log_dir)
    print_client_summary(clients, target_mac)

if __name__ == "__main__":
    main()
