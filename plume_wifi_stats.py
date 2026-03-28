#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Plume WiFi Statistics Parser
Analyzes wireless performance, client connections, and radio stats
"""

import re
import sys
import io
from pathlib import Path
from collections import defaultdict, Counter
from datetime import datetime

# Fix encoding for Windows
if sys.platform == 'win32':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

def get_hostnames(log_dir):
    """Extract hostname mapping from DHCP leases"""
    hostnames = {}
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
                            hostnames[mac] = hostname
        except:
            pass
    return hostnames

def parse_wifi_stats(log_dir):
    """Extract WiFi statistics from Plume logs"""
    
    stats = {
        'radios': {},
        'vaps': {},
        'clients_online': set(),
        'clients_offline': set(),
        'all_clients': {},
        'channels': {},
        'interference': [],
        'roaming_events': [],
        'band_steering': [],
        'errors': []
    }
    
    log_dir = Path(log_dir)
    hostnames = get_hostnames(log_dir)
    
    # Parse radio info from wl command outputs
    for wl_file in log_dir.glob('wl_-i_wl?_chanspec'):
        try:
            radio = wl_file.name.split('_')[2]  # Extract wl0 or wl1
            if radio not in stats['radios']:
                stats['radios'][radio] = {
                    'enabled': True,
                    'channel': None,
                    'txpower': None,
                    'clients': 0,
                    'band': None,
                    'ssid': None,
                    'bssid': None
                }
            
            with open(wl_file, 'r') as f:
                chanspec = f.read().strip()
                chan_match = re.search(r'(\d+)', chanspec)
                if chan_match:
                    channel = int(chan_match.group(1))
                    stats['radios'][radio]['channel'] = channel
                    stats['radios'][radio]['band'] = '5GHz' if channel > 14 else '2.4GHz'
        except:
            pass
    
    # Get TX power
    for pwr_file in log_dir.glob('wl_-i_wl?_txpwr'):
        try:
            radio = pwr_file.name.split('_')[2]
            with open(pwr_file, 'r') as f:
                content = f.read()
                pwr_match = re.search(r'(\d+(?:\.\d+)?)\s*dBm', content)
                if pwr_match and radio in stats['radios']:
                    stats['radios'][radio]['txpower'] = float(pwr_match.group(1))
        except:
            pass
    
    # Get SSID for main radios
    for ssid_file in log_dir.glob('wl_-i_wl?_ssid'):
        try:
            radio = ssid_file.name.split('_')[2]
            with open(ssid_file, 'r') as f:
                ssid = f.read().strip()
                if ssid and radio in stats['radios']:
                    stats['radios'][radio]['ssid'] = ssid
        except:
            pass
    
    # Parse VAP information (wl0.1, wl0.2, etc.)
    for ssid_file in log_dir.glob('wl_-i_wl?.*_ssid'):
        try:
            parts = ssid_file.name.split('_')
            if len(parts) >= 3:
                vap = parts[2]  # wl0.1, wl1.2, etc.
                if '.' in vap:
                    stats['vaps'][vap] = {
                        'ssid': None,
                        'bssid': None,
                        'enabled': None,
                        'channel': None,
                        'txpower': None,
                        'clients': 0
                    }
                    
                    with open(ssid_file, 'r') as f:
                        stats['vaps'][vap]['ssid'] = f.read().strip()
                    
                    # Get VAP status
                    bss_file = log_dir / f'wl_-i_{vap}_bss'
                    if bss_file.exists():
                        with open(bss_file, 'r') as f:
                            bss_status = f.read().strip()
                            stats['vaps'][vap]['enabled'] = 'up' in bss_status.lower()
                    
                    # Get VAP channel (inherited from main radio)
                    chan_file = log_dir / f'wl_-i_{vap}_chanspec'
                    if chan_file.exists():
                        with open(chan_file, 'r') as f:
                            chanspec = f.read().strip()
                            chan_match = re.search(r'(\d+)', chanspec)
                            if chan_match:
                                stats['vaps'][vap]['channel'] = int(chan_match.group(1))
                    
                    # Get VAP TX power
                    pwr_file = log_dir / f'wl_-i_{vap}_curpower'
                    if pwr_file.exists():
                        with open(pwr_file, 'r') as f:
                            content = f.read()
                            pwr_match = re.search(r'(\d+(?:\.\d+)?)\s*dBm', content)
                            if pwr_match:
                                stats['vaps'][vap]['txpower'] = float(pwr_match.group(1))
        except:
            pass
    
    # Get client counts and MACs from assoclist files
    for assoc_file in log_dir.glob('wl_-i_*_assoclist'):
        try:
            vap_or_radio = assoc_file.name.split('_')[2]
            with open(assoc_file, 'r') as f:
                content = f.read()
                macs = re.findall(r'([0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2})', content, re.IGNORECASE)
                for mac in macs:
                    mac = mac.upper()
                    stats['clients_online'].add(mac)
                    hostname = hostnames.get(mac, 'Hostname Unknown')
                    stats['all_clients'][mac] = {
                        'hostname': hostname,
                        'online': True,
                        'interface': vap_or_radio
                    }
        except:
            pass
    
    # Parse all messages files for events and offline clients
    for messages_file in sorted(log_dir.glob('messages_*')):
        try:
            with open(messages_file, 'r', errors='ignore') as f:
                for line in f:
                    # Find client MACs from DHCP
                    if 'DHCP' in line:
                        mac_match = re.search(r'([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})', line)
                        if mac_match:
                            mac = mac_match.group(1).upper()
                            if mac not in stats['clients_online'] and mac not in stats['clients_offline']:
                                hostname = hostnames.get(mac, 'Hostname Unknown')
                                stats['clients_offline'].add(mac)
                                if mac not in stats['all_clients']:
                                    stats['all_clients'][mac] = {
                                        'hostname': hostname,
                                        'online': False
                                    }
                    
                    # Band steering events
                    if 'steer' in line.lower() and 'bssid' in line.lower():
                        stats['band_steering'].append(line.strip())
                    
                    # Roaming events  
                    if 'btm' in line.lower() or 'handoff' in line.lower():
                        stats['roaming_events'].append(line.strip())
                    
                    # Errors
                    if 'ERROR' in line or 'WARN' in line:
                        if any(x in line for x in ['wl0', 'wl1', 'hostapd', 'wifi', 'wireless']):
                            stats['errors'].append(line.strip())
        except:
            pass
    
    return stats

def print_wifi_summary(stats):
    """Print formatted WiFi statistics"""
    
    print("=" * 70)
    print("PLUME WIFI STATISTICS")
    print("=" * 70)
    
    # Radio Summary
    print("\n--- RADIO INFORMATION ---")
    if stats['radios']:
        for radio, info in sorted(stats['radios'].items()):
            band = info.get('band', 'Unknown')
            ssid = info.get('ssid', 'N/A')
            print(f"\n{radio.upper()} ({band}):")
            print(f"  SSID:       {ssid}")
            print(f"  Channel:    {info.get('channel', 'Unknown')}")
            print(f"  TX Power:   {info.get('txpower', 'Unknown')} dBm")
            print(f"  Status:     {'Enabled' if info.get('enabled') else 'Disabled'}")
    else:
        print("  No radio information found")
    
    # VAP/BSSID Summary
    if stats['vaps']:
        print("\n--- VIRTUAL ACCESS POINTS (VAPs) ---")
        for vap, info in sorted(stats['vaps'].items()):
            ssid = info.get('ssid', 'N/A')
            status = 'Enabled' if info.get('enabled') else 'Disabled'
            channel = info.get('channel', 'Inherited')
            txpower = info.get('txpower', 'Inherited')
            
            print(f"\n{vap.upper()}:")
            print(f"  SSID:       {ssid}")
            print(f"  Channel:    {channel}")
            print(f"  TX Power:   {txpower} dBm")
            print(f"  Status:     {status}")
    
    # Client Summary
    print(f"\n--- CLIENT CONNECTIONS ---")
    print(f"Total unique clients: {len(stats['all_clients'])}")
    print(f"Currently Online:     {len(stats['clients_online'])}")
    print(f"Currently Offline:    {len(stats['clients_offline'])}")
    
    # Online Clients
    if stats['clients_online']:
        print(f"\n--- ACTIVE CLIENTS (Online) ---")
        for i, mac in enumerate(sorted(stats['clients_online']), 1):
            client_info = stats['all_clients'].get(mac, {})
            hostname = client_info.get('hostname', 'Hostname Unknown')
            interface = client_info.get('interface', 'Unknown')
            print(f"{i}. {mac} ({hostname}) - Interface: {interface}")
    
    # Offline Clients
    if stats['clients_offline']:
        print(f"\n--- OFFLINE CLIENTS ---")
        for i, mac in enumerate(sorted(stats['clients_offline']), 1):
            client_info = stats['all_clients'].get(mac, {})
            hostname = client_info.get('hostname', 'Hostname Unknown')
            print(f"{i}. {mac} ({hostname})")
    
    # Band Steering
    if stats['band_steering']:
        print(f"\n--- BAND STEERING EVENTS ---")
        print(f"Total events: {len(stats['band_steering'])}")
        print("\nRecent events (last 30):")
        for event in stats['band_steering'][-30:]:
            print(f"  {event[:150]}")
    
    # Roaming
    if stats['roaming_events']:
        print(f"\n--- ROAMING EVENTS ---")
        print(f"Total events: {len(stats['roaming_events'])}")
        print("\nRecent events (last 30):")
        for event in stats['roaming_events'][-30:]:
            print(f"  {event[:150]}")
    
    # Errors
    if stats['errors']:
        print(f"\n--- WIFI ERRORS/WARNINGS ---")
        print(f"Total: {len(stats['errors'])}")
        print("\nRecent errors (last 30):")
        for error in stats['errors'][-30:]:
            print(f"  {error[:150]}")
    
    # Action Recommendations
    print(f"\n--- RECOMMENDED ACTIONS ---")
    issues_found = False
    
    # Check channel selection
    for radio, info in stats['radios'].items():
        channel = info.get('channel')
        band = info.get('band')
        if band == '2.4GHz' and channel not in [1, 6, 11]:
            issues_found = True
            print(f"  WARNING: {radio} on channel {channel} (2.4GHz):")
            print(f"    - Recommend using channel 1, 6, or 11 to avoid overlap")
        
        txpower = info.get('txpower')
        if txpower and txpower < 15:
            issues_found = True
            print(f"  WARNING: {radio} low TX power ({txpower} dBm):")
            print(f"    - May indicate hardware issue or power reduction setting")
            print(f"    - Normal range is 20-31 dBm")
    
    # Check client load
    online_count = len(stats['clients_online'])
    if online_count > 40:
        issues_found = True
        print(f"  WARNING: High client load: {online_count} clients online")
        print("    - Consider adding additional pods to distribute load")
        print("    - Monitor for performance degradation")
    
    # Check band steering
    if len(stats['band_steering']) > 500:
        issues_found = True
        print(f"  WARNING: Excessive band steering: {len(stats['band_steering'])} events")
        print("    - May indicate coverage issues or poor 5GHz coverage")
        print("    - Check pod placement and signal strength")
    
    # Check roaming
    if len(stats['roaming_events']) > 1000:
        issues_found = True
        print(f"  WARNING: High roaming activity: {len(stats['roaming_events'])} events")
        print("    - Check if pods are too close together")
        print("    - Verify backhaul quality between pods")
    
    # Check errors
    if len(stats['errors']) > 100:
        issues_found = True
        print(f"  WARNING: High error count: {len(stats['errors'])} WiFi errors/warnings")
        print("    - Review error messages above for patterns")
        print("    - May indicate radio hardware issues or interference")
    
    if not issues_found:
        print("  OK: No major issues detected")
        print("    WiFi configuration and performance appear normal")
    
    print("\n" + "=" * 70)

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_wifi_stats.py <log_directory>")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    stats = parse_wifi_stats(Path(log_dir))
    print_wifi_summary(stats)

if __name__ == "__main__":
    main()
