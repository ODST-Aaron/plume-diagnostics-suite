#!/usr/bin/env python3
"""
Plume Device Overview Parser
Extracts key device information from Plume/OpenSync logs
"""

import re
import sys
from pathlib import Path
from datetime import datetime
from collections import defaultdict

def parse_device_info(log_dir):
    """Extract device model, firmware, MAC addresses, and uptime"""
    
    device_info = {
        'mac_address': None,
        'model': None,
        'firmware_version': None,
        'opensync_version': None,
        'serial_number': None,
        'uptime': None,
        'pod_type': None,
        'node_id': None,
        'location_id': None
    }
    
    log_dir = Path(log_dir)
    
    # Check OpenSync version file
    version_file = log_dir / '_usr_opensync_.version'
    if version_file.exists():
        try:
            with open(version_file, 'r') as f:
                device_info['opensync_version'] = f.read().strip()
        except:
            pass
    
    # Check OpenSync versions file (more detailed)
    versions_file = log_dir / '_usr_opensync_.versions'
    if versions_file.exists():
        try:
            with open(versions_file, 'r') as f:
                content = f.read()
                fw_match = re.search(r'VERSION_FW[:\s=]+([^\s]+)', content)
                if fw_match:
                    device_info['firmware_version'] = fw_match.group(1)
                model_match = re.search(r'MODEL[:\s=]+([^\s]+)', content)
                if model_match:
                    device_info['model'] = model_match.group(1)
                    # Set device type based on model
                    model_upper = model_match.group(1).upper()
                    if 'EVO' in model_upper:
                        device_info['pod_type'] = 'Evolution Digital Gateway'
                    elif 'GIGASPIRE' in model_upper or 'GS' in model_upper:
                        device_info['pod_type'] = 'Calix GigaSpire'
                    elif 'EX' in model_upper and 'ZYXEL' not in model_upper:
                        device_info['pod_type'] = 'Zyxel Gateway'
        except:
            pass
    
    # Get uptime from file
    uptime_file = log_dir / 'uptime'
    if uptime_file.exists():
        try:
            with open(uptime_file, 'r') as f:
                device_info['uptime'] = f.read().strip()
        except:
            pass
    
    # Get meminfo to check for device type
    meminfo_file = log_dir / '_proc_meminfo'
    if meminfo_file.exists():
        try:
            with open(meminfo_file, 'r') as f:
                content = f.read()
                mem_match = re.search(r'MemTotal:\s+(\d+)', content)
                if mem_match:
                    mem_kb = int(mem_match.group(1))
                    # SuperPod typically has 512MB, SuperPod AX has 1GB+
                    if mem_kb > 900000:
                        device_info['pod_type'] = 'SuperPod AX'
                    else:
                        device_info['pod_type'] = 'SuperPod'
        except:
            pass
    
    # Parse wl interface info for MAC addresses and radio info
    wl0_ver = log_dir / 'wl_-i_wl0_ver'
    if wl0_ver.exists():
        try:
            with open(wl0_ver, 'r') as f:
                content = f.read()
                # Broadcom driver version can give us chipset info
                if '43684' in content or 'WiFi-6' in content or '11ax' in content:
                    device_info['pod_type'] = 'SuperPod AX (WiFi 6)'
                elif not device_info['pod_type']:
                    device_info['pod_type'] = 'SuperPod (WiFi 5)'
        except:
            pass
    
    # Get firmware from dm --show-info
    dm_info = log_dir / '_usr_opensync_bin_dm_--show-info'
    if dm_info.exists():
        try:
            with open(dm_info, 'r') as f:
                content = f.read()
                # Parse key=value format
                for line in content.split('\n'):
                    if '=' in line:
                        key, value = line.split('=', 1)
                        key = key.strip().lower()
                        value = value.strip()
                        
                        if key == 'firmware_version':
                            device_info['firmware_version'] = value
                        elif key == 'model':
                            device_info['model'] = value.upper()
                            # Set device type based on model
                            if 'EVO' in value.upper():
                                device_info['pod_type'] = 'Evolution Digital Gateway'
                            elif 'GIGASPIRE' in value.upper() or value.upper().startswith('GS'):
                                device_info['pod_type'] = 'Calix GigaSpire'
                            elif value.upper().startswith('EX') and 'ZYXEL' not in value.upper():
                                device_info['pod_type'] = 'Zyxel Gateway'
                        elif key == 'serial_number':
                            device_info['serial_number'] = value
                        elif key == 'id' and not device_info['node_id']:
                            device_info['node_id'] = value
                            # ID is often the MAC without colons
                            if len(value) == 12 and all(c in '0123456789ABCDEFabcdef' for c in value):
                                mac = ':'.join(value[i:i+2] for i in range(0, 12, 2))
                                device_info['mac_address'] = mac.upper()
        except:
            pass
    
    # Get node ID from ovsdb-client dump
    ovsdb_file = log_dir / 'ovsdb-client_dump'
    if ovsdb_file.exists():
        try:
            with open(ovsdb_file, 'r', errors='ignore') as f:
                content = f.read(50000)  # Read first 50KB
                node_match = re.search(r'node_id["\s:]+([0-9A-Fa-f-]+)', content)
                if node_match:
                    device_info['node_id'] = node_match.group(1)
                # Also try to get redirector_addr as location hint
                loc_match = re.search(r'location_id["\s:]+([0-9A-Fa-f-]+)', content)
                if loc_match:
                    device_info['location_id'] = loc_match.group(1)
        except:
            pass
    
    # Try to get MAC from interface info
    ifconfig_file = log_dir / 'ifconfig_-a'
    if ifconfig_file.exists() and not device_info['mac_address']:
        try:
            with open(ifconfig_file, 'r') as f:
                content = f.read()
                # Look for br0 MAC (usually the base MAC)
                mac_match = re.search(r'br0.*?HWaddr\s+([0-9A-Fa-f:]{17})', content, re.DOTALL)
                if mac_match:
                    device_info['mac_address'] = mac_match.group(1).upper()
                # Also try eth0 as fallback
                if not device_info['mac_address']:
                    mac_match = re.search(r'eth0.*?HWaddr\s+([0-9A-Fa-f:]{17})', content, re.DOTALL)
                    if mac_match:
                        device_info['mac_address'] = mac_match.group(1).upper()
        except:
            pass
    
    # Get MAC from OVSDB if still not found
    if not device_info['mac_address'] and ovsdb_file.exists():
        try:
            with open(ovsdb_file, 'r', errors='ignore') as f:
                content = f.read(100000)
                # Look for base MAC or device MAC
                mac_match = re.search(r'"mac"\s*:\s*"([0-9A-Fa-f:]{17})"', content)
                if mac_match:
                    device_info['mac_address'] = mac_match.group(1).upper()
        except:
            pass
    
    return device_info

def main():
    if len(sys.argv) < 2:
        print("Usage: plume_device_overview.py <log_directory>")
        sys.exit(1)
    
    log_dir = sys.argv[1]
    
    print("=" * 60)
    print("PLUME DEVICE OVERVIEW")
    print("=" * 60)
    
    info = parse_device_info(log_dir)
    
    print(f"\nDevice Type:        {info['pod_type'] or 'OpenSync Device'}")
    print(f"Model:              {info['model'] or 'Unknown'}")
    print(f"Serial Number:      {info['serial_number'] or 'Unknown'}")
    print(f"MAC Address:        {info['mac_address'] or 'Unknown'}")
    print(f"Node ID:            {info['node_id'] or 'Unknown'}")
    print(f"\nFirmware Version:   {info['firmware_version'] or 'Unknown'}")
    print(f"OpenSync Version:   {info['opensync_version'] or 'Unknown'}")
    print(f"Uptime:             {info['uptime'] or 'Unknown'}")
    print(f"\nLocation ID:        {info['location_id'] or 'Unknown'}")
    
    print("\n" + "=" * 60)

if __name__ == "__main__":
    main()
